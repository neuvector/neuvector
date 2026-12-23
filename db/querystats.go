package db

import (
	"errors"
	"fmt"
	"time"

	"github.com/doug-martin/goqu/v9"
	_ "github.com/mattn/go-sqlite3"
)

type QueryStat struct {
	Db_ID        int
	QueryID      string
	CreationTime int64
	LoginID      string // APIKey will be different for each request..
	LoginName    string
	LoginType    int // 0=JWTToken, 1=APIKey
	Data1        string
	Data2        string
	Data3        string
	FileDBReady  int
	Type         int // QueryStateType_Vul(0), QueryStateType_Asset(1)
}

func PopulateQueryStat(queryStat *QueryStat) (int, error) {
	dialect := goqu.Dialect("sqlite3")
	ds := dialect.Insert(Table_querystats).Rows(
		goqu.Record{
			"token":            queryStat.QueryID,
			"create_timestamp": queryStat.CreationTime,
			"login_type":       queryStat.LoginType,
			"login_id":         queryStat.LoginID,
			"login_name":       queryStat.LoginName,
			"data1":            queryStat.Data1,
			"data2":            queryStat.Data2,
			"data3":            queryStat.Data3,
			"filedb_ready":     queryStat.FileDBReady,
			"type":             queryStat.Type,
		},
	)
	sql, args, err := ds.Prepared(true).ToSQL()
	if err != nil {
		return 0, fmt.Errorf("failed to build query stat insert query: %w", err)
	}

	// execute the statement
	var lastErr error
	for retry := 0; retry < 50; retry++ {
		result, err := dbHandle.Exec(sql, args...)
		if err != nil {
			if shouldRetry(err) {
				time.Sleep(time.Millisecond * time.Duration(retry*retry))
				lastErr = err
				continue
			}
			return 0, err
		}

		lastInsertID, err := result.LastInsertId()
		if err != nil {
			return 0, err
		}

		return int(lastInsertID), nil
	}

	if lastErr != nil && shouldRetry(lastErr) {
		return 0, lastErr
	}

	return 0, errors.New("populate query stat failed")
}

func GetQueryStat(token string) (*QueryStat, error) {
	if err := validateQueryID(token); err != nil {
		return nil, err
	}
	dialect := goqu.Dialect("sqlite3")

	columns := []interface{}{"id", "token", "create_timestamp", "login_type", "login_id", "login_name", "data1", "data2", "data3", "filedb_ready", "type"}
	sql, args, err := dialect.From(Table_querystats).Select(columns...).Where(goqu.C("token").Eq(token)).Prepared(true).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("failed to build query: %w", err)
	}

	var lastErr error
	for retry := 0; retry < 50; retry++ {
		rows, err := dbHandle.Query(sql, args...)
		if err != nil {
			if shouldRetry(err) {
				time.Sleep(time.Millisecond * time.Duration(retry*retry))
				lastErr = err
				continue
			}
			return nil, err
		}
		defer rows.Close()

		stat := &QueryStat{}
		if rows.Next() {
			err = rows.Scan(&stat.Db_ID, &stat.QueryID, &stat.CreationTime, &stat.LoginType, &stat.LoginID,
				&stat.LoginName, &stat.Data1, &stat.Data2, &stat.Data3, &stat.FileDBReady, &stat.Type)
			if err != nil {
				return nil, err
			}
			return stat, nil
		}
		break
	}

	if lastErr != nil && shouldRetry(lastErr) {
		return nil, lastErr
	}

	return nil, errors.New("no such query token")
}

func GetExceededSessions(loginName, loginID string, loginType int) ([]string, error) {
	dialect := goqu.Dialect("sqlite3")

	records := make([]string, 0)
	columns := []interface{}{"token"}

	expLoginName := goqu.Ex{"login_name": loginName}
	// expLoginId := goqu.Ex{"login_id": loginID}

	nLimit := 10
	if loginType == 1 {
		nLimit = 2 // apikey
	}
	// sql, args, err := dialect.From(Table_querystats).Select(columns...).Where(goqu.And(expLoginName, expLoginId)).Order(goqu.C("create_timestamp").Desc()).Limit(100).Offset(uint(nLimit)).Prepared(true).ToSQL()
	sql, args, err := dialect.From(Table_querystats).Select(columns...).Where(goqu.And(expLoginName)).Order(goqu.C("create_timestamp").Desc()).Limit(100).Offset(uint(nLimit)).Prepared(true).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("failed to build query: %w", err)
	}

	rows, err := dbHandle.Query(sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var token string
		err = rows.Scan(&token)
		if err != nil {
			return nil, err
		}

		records = append(records, token)
	}

	// exceed 2 hours of create_timestamp
	t := time.Now().UTC().Unix() - 7200
	sql, args, err = dialect.From(Table_querystats).Select(columns...).Where(goqu.Ex{"create_timestamp": goqu.Op{"lt": t}}).Prepared(true).ToSQL()
	if err != nil {
		return nil, fmt.Errorf("failed to build time-based query: %w", err)
	}

	rows, err = dbHandle.Query(sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var token string
		err = rows.Scan(&token)
		if err != nil {
			return nil, err
		}

		records = append(records, token)
	}

	return records, nil
}

func setFileDbState(queryID string, newValue int) error {
	dialect := goqu.Dialect("sqlite3")
	sql, args, err := dialect.Update(Table_querystats).Where(goqu.C("token").Eq(queryID)).Set(
		goqu.Record{
			"filedb_ready": newValue,
		},
	).Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("failed to build file db state update query: %w", err)
	}

	_, err = dbHandle.Exec(sql, args...)
	if err != nil {
		return err
	}

	return nil
}

func DeleteQuerySessionByQueryID(queryID string) error {
	qs, err := GetQueryStat(queryID)
	if err != nil {
		return err
	}

	// delete record in querystats table
	dialect := goqu.Dialect("sqlite3")
	sql, args, err := dialect.Delete("querystats").Where(goqu.ExOr{"id": goqu.Op{"eq": qs.Db_ID}}).Prepared(true).ToSQL()
	if err != nil {
		return fmt.Errorf("failed to build query session delete query: %w", err)
	}
	_, err = dbHandle.Exec(sql, args...)
	if err != nil {
		return err
	}

	// delete session table in memory
	err1 := deleteSessionTempTableInMemDb(queryID)
	if err1 != nil {
		err1 = fmt.Errorf("failed to delete temp table in memory: %w", err1)
	}

	// delete the session table in file-based db, ignore the error
	err2 := deleteSessionFileDb(queryID)
	if err2 != nil {
		err2 = fmt.Errorf("failed to delete temp table file: %w", err2)
	}

	return errors.Join(err1, err2)
}

func deleteSessionTempTableInMemDb(queryID string) error {
	tableName, err := formatSessionTempTableName(queryID)
	if err != nil {
		return err
	}
	if !regexTempTableName.MatchString(tableName) {
		return errors.New("invalid temp table name")
	}

	memdbMutex.Lock()
	defer memdbMutex.Unlock()

	db := memoryDbHandle
	err = nil

	// SQLite does not support parameterized substitution for table and column names, only for values.
	// tableName is in the format "tmp_session_%s" where the "%s" part is a hex-encoded string(consists of the 16 lowercase hexadecimal characters: 0123456789abcdef)
	// that SQL injection is impossible thru it
	sql := fmt.Sprintf("DROP TABLE IF EXISTS '%s';", tableName)
	for i := 0; i < 10; i++ {
		_, err = db.Exec(sql)
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		break
	}
	if err != nil {
		err = fmt.Errorf("too many failed attempts: %w", err)
	}

	return err
}
