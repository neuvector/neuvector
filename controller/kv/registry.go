package kv

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/neuvector/neuvector/controller/access"
	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/common"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
)

const registryDataDir = NeuvectorDir + "registry/"
const summarySuffix = ".sum"
const reportSuffix = ".gz"

func checkLocalPath(base string, elem ...string) (string, error) {
	localpath := path.Join(elem...)
	if !filepath.IsLocal(localpath) {
		log.WithFields(log.Fields{"localpath": localpath}).Error("invalid file path")
		return "", fmt.Errorf("Invalid file path")
	}
	return path.Join(base, localpath), nil
}

func registryImageSummaryFileName(name, id string) (string, error) {
	return checkLocalPath(registryDataDir, name, id+summarySuffix)
}

func registryImageReportFileName(name, id string) (string, error) {
	return checkLocalPath(registryDataDir, name, id+reportSuffix)
}

func writeRegistryImageSummary(name, id string, dat []byte) error {
	path, err := checkLocalPath(registryDataDir, name)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.MkdirAll(path, 0755); err != nil {
			log.WithFields(log.Fields{"error": err, "path": path}).Error()
		}
	}
	filename, err := registryImageSummaryFileName(name, id)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filename, dat, 0755); err != nil {
		log.WithFields(log.Fields{"error": err, "filename": filename}).Error("Unable to write file")
		return err
	}
	return nil
}

func writeRegistryImageReport(name, id string, dat []byte) error {
	path, err := checkLocalPath(registryDataDir, name)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.MkdirAll(path, 0755); err != nil {
			log.WithFields(log.Fields{"error": err, "path": path}).Error()
		}
	}
	filename, err := registryImageReportFileName(name, id)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filename, dat, 0755); err != nil {
		log.WithFields(log.Fields{"error": err, "filename": filename}).Error("Unable to write file")
		return err
	}
	return nil
}

func deleteRegistryImageSummary(name, id string) error {
	filename, err := registryImageSummaryFileName(name, id)
	if err != nil {
		return err
	}
	return os.Remove(filename)
}

func deleteRegistryImageReport(name, id string) error {
	filename, err := registryImageReportFileName(name, id)
	if err != nil {
		return err
	}
	return os.Remove(filename)
}

func createRegistryDir(name string) error {
	path, err := checkLocalPath(registryDataDir, name)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return os.MkdirAll(path, 0755)
	} else {
		return nil
	}
}

func deleteRegistryDir(name string) error {
	path, err := checkLocalPath(registryDataDir, name)
	if err != nil {
		return err
	}
	return os.RemoveAll(path)
}

func restoreToCluster(reg, fedRole string) string {
	isFedReg := strings.HasPrefix(reg, api.FederalGroupPrefix)

	var restored int // # of restored image scan results
	var scanNotFinished int

	regPath, err := checkLocalPath(registryDataDir, reg)
	if err != nil {
		log.WithFields(log.Fields{"name": reg, "err": err}).Error("skip")
		return ""
	}
	log.WithFields(log.Fields{"regPath": regPath, "name": reg, "fedRole": fedRole}).Debug("Restore to cluster")

	// 1. Read summary first
	sums := make([]*share.CLUSRegistryImageSummary, 0)
	if !isFedReg || fedRole == api.FedRoleMaster || (fedRole == api.FedRoleJoint && isFedReg) {
		err2 := filepath.Walk(regPath, func(path string, info os.FileInfo, err error) error {
			if info != nil && strings.HasSuffix(path, summarySuffix) {
				value, err := os.ReadFile(path)
				if err == nil {
					var sum share.CLUSRegistryImageSummary
					if err = json.Unmarshal(value, &sum); err == nil {
						if sum.Status == api.ScanStatusFinished {
							sums = append(sums, &sum)
						} else {
							scanNotFinished++
						}
					} else {
						log.WithFields(log.Fields{"error": err, "path": path}).Error("Failed to unmarshal summary")
					}
				} else {
					log.WithFields(log.Fields{"error": err, "path": path}).Error("Failed to read summary")
				}
			}
			return nil
		})
		if err2 != nil {
			log.WithFields(log.Fields{"error": err2.Error(), "dir": regPath}).Error("Failed to walk directory")
		}
	} else {
		os.RemoveAll(regPath)
	}

	// 2. Sort summary new to old, and remove the old ones
	if len(sums) > api.ScanPersistImageMax {
		sort.Slice(sums, func(i, j int) bool { return sums[i].ScannedAt.After(sums[j].ScannedAt) })
		dels := sums[api.ScanPersistImageMax:]
		sums = sums[:api.ScanPersistImageMax]

		for _, sum := range dels {
			os.Remove(path.Join(regPath, sum.ImageID+summarySuffix))
			os.Remove(path.Join(regPath, sum.ImageID+reportSuffix))
		}
		log.WithFields(log.Fields{"count": len(dels)}).Info("Remove old images")
	}

	// 3. Read the report and write both into kv
	for _, sum := range sums {
		rptFile := path.Join(regPath, sum.ImageID+reportSuffix)
		vReport, vErr := os.ReadFile(rptFile)
		if vErr == nil {
			// 3-1. must restore scan/data/image/{reg}/{id} key first !
			// vReport is the on-disk gzipped report; it may exceed Consul's
			// per-value limit, so restore it via putReport (matches PutRegistryImageSummaryAndReport).
			vKey := share.CLUSRegistryImageDataKey(reg, sum.ImageID)
			if err := putReport(vKey, vReport); err != nil {
				log.WithFields(log.Fields{"error": err}).Error("Failed to restore report to cluster")
			} else {
				// 3-2. then restore scan/state/image/{reg}/{id} key
				var sErr error
				sKey := share.CLUSRegistryImageStateKey(reg, sum.ImageID)
				vSummary, err := json.Marshal(&sum)
				if err != nil {
					log.WithError(err).Warn("failed to marshal registry image summary during restore")
					continue
				}
				if sErr = cluster.Put(sKey, vSummary); sErr != nil {
					rollbackRestoredReport(vKey, sKey)
					log.WithFields(log.Fields{"error": sErr}).Error("Failed to restore summary to cluster")
				} else {
					restored++
				}
			}
		} else {
			log.WithFields(log.Fields{"error": vErr, "path": rptFile}).Error("Failed to read report")
		}
	}

	return fmt.Sprintf("[%s:%d/%d]", reg, scanNotFinished, restored)
}

func restoreRegistry(ch chan<- error, importInfo fedRulesRevInfo) {
	scanRevs, _, err := clusHelper.GetFedScanRevisions()
	if err != nil {
		log.WithError(err).Warn("Failed to get fed scan revisions")
	}
	if scanRevs.Restoring {
		if elapsed := time.Since(scanRevs.RestoreAt); elapsed > time.Duration(5)*time.Minute {
			log.WithFields(log.Fields{"restored_at": scanRevs.RestoreAt}).Info()
			scanRevs.Restoring = false
		}
	}

	if !scanRevs.Restoring {
		// assign random numbers to RegConfigRev, ScannedRegRevs & ScannedRepoRev on managed clusters so that the first scan data polling is always triggered
		files, err := os.ReadDir(registryDataDir)
		if err != nil {
			log.WithFields(log.Fields{"fedRole": importInfo.fedRole}).Error("Failed to read registry directory")
		} else {
			if scanRevs.ScannedRegRevs == nil {
				scanRevs.ScannedRegRevs = make(map[string]uint64)
			}
			scanRevs.Restoring = true
			scanRevs.RestoreAt = time.Now().UTC()
			if err := clusHelper.PutFedScanRevisions(&scanRevs, nil); err != nil {
				log.WithError(err).Warn("Failed to put fed scan revisions")
			}

			randRev := uint64(rand.Uint32())
			if randRev == 0 {
				randRev = uint64(rand.Uint32())
			}
			fedScannedRegRevs := make(map[string]uint64)
			restoreResult := make([]string, 0, len(files)+1)
			acc := access.NewFedAdminAccessControl()
			var fedScannedRepoRev uint64 = 0
			for _, info := range files {
				name := info.Name()
				if info.IsDir() && name != "" && name != "." {
					skip := false
					// no matter deployRegScanData/deployRepoScanData is true or not, always restore fed registry/repo scan result(if any in backup)
					config, _, err := clusHelper.GetRegistry(name, acc)
					if err != nil {
						log.WithError(err).Warn("Failed to get registry during restore")
					}
					if config == nil {
						if name != common.RegistryFedRepoScanName && name != common.RegistryRepoScanName {
							if strings.HasPrefix(name, api.FederalGroupPrefix) && importInfo.fedRole == api.FedRoleJoint {
								// when a fed registry's scan result is restored on joint cluster, its fed registry key may not exist in kv yet.
								// when this happens, we need to create a pseudo fed registry key so that the scan result can be restored successfully
								log.WithFields(log.Fields{"name": name}).Info("add pseudo fed registry key")
								if err := clusHelper.PutRegistryIfNotExist(&share.CLUSRegistryConfig{Name: name, CfgType: share.FederalCfg}); err != nil {
									log.WithError(err).Warn("Failed to create pseudo fed registry key")
								}
								time.Sleep(time.Second)
							} else {
								log.WithFields(log.Fields{"name": name}).Error("registry not found")
								skip = true
							}
						}
					}
					if !skip {
						if result := restoreToCluster(name, importInfo.fedRole); result != "" {
							restoreResult = append(restoreResult, result)
						}
						if strings.HasPrefix(name, api.FederalGroupPrefix) {
							if name == common.RegistryFedRepoScanName {
								// scan/state/image/fed._repo_scan/... & scan/data/image/fed._repo_scan/... are only available on managed clusters
								if importInfo.fedRole == api.FedRoleJoint {
									fedScannedRepoRev = randRev
								}
							} else {
								fedScannedRegRevs[name] = randRev
							}
						} else if name == common.RegistryRepoScanName && importInfo.fedRole == api.FedRoleMaster {
							// scan/state/image/_repo_scan/... & scan/data/image/_repo_scan/... on master cluster are for fed repo
							fedScannedRepoRev = randRev
						}
					}
				}
			}

			restoreResults := strings.Join(restoreResult, ", ")
			lock, err := clusHelper.AcquireLock(share.CLUSLockFedScanDataKey, clusterLockWait)
			if err == nil {
				defer clusHelper.ReleaseLock(lock)

				retry := 0
				for retry < 3 {
					scanRevs, rev, err := clusHelper.GetFedScanRevisions()
					if err != nil {
						break
					}

					// assign random numbers to RegConfigRev, ScannedRegRevs & ScannedRepoRev on managed clusters so that the first scan data polling is always triggered
					scanRevs.Restoring = false
					scanRevs.RegConfigRev = randRev
					for name, value := range scanRevs.ScannedRegRevs {
						if _, ok := fedScannedRegRevs[name]; !ok {
							fedScannedRegRevs[name] = value
						}
					}
					scanRevs.ScannedRegRevs = fedScannedRegRevs
					scanRevs.ScannedRepoRev = fedScannedRepoRev
					if err = clusHelper.PutFedScanRevisions(&scanRevs, &rev); err == nil {
						log.WithFields(log.Fields{"scanRevs": scanRevs}).Info()
						if len(restoreResult) > 0 {
							clog := share.CLUSEventLog{
								Event:      share.CLUSEvScanDataRestored,
								ReportedAt: time.Now().UTC(),
								Msg:        fmt.Sprintf("Restored scan data: %s", restoreResults),
							}
							if err := evqueue.Append(&clog); err != nil {
								log.WithError(err).Warn("Failed to append scan data restored event")
							}
						}
						break
					}
					retry++
				}
				if retry >= 3 {
					log.WithFields(log.Fields{"error": err, "restoreResults": restoreResults, "scanRevs": scanRevs}).Error("Failed to update fed scan revisions")
				}
			}
			for i := 0; i < 3; i++ {
				if scanRevs, rev, err := clusHelper.GetFedScanRevisions(); err == nil {
					scanRevs.Restoring = false
					if err = clusHelper.PutFedScanRevisions(&scanRevs, &rev); err == nil {
						break
					}
					time.Sleep(time.Second * 2)
				}
			}
		}
		log.Info("Done")

		//ch <- err
	}
}

// rollbackRestoredReport deletes a restored report after its summary write
// failed. The write may have committed without a response, so the report is
// deleted only when the summary is known to be absent.
func rollbackRestoredReport(dataKey, stateKey string) {
	if _, err := kvGet(stateKey); !errors.Is(err, cluster.ErrKeyNotFound) {
		log.WithFields(log.Fields{"key": stateKey, "error": err}).Warn("summary may be stored, keep the restored report")
		return
	}
	if err := deleteReport(dataKey); err != nil {
		log.WithError(err).Warn("failed to delete registry image data key during restore")
	}
}
