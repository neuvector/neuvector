package remote_repository

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestGitHubExportSkipsSameContent(t *testing.T) {
	remote := []byte("kind: NvSecurityRule\nname: test\n")
	encoded := base64.StdEncoding.EncodeToString(remote)
	encoded = encoded[:10] + "\n" + encoded[10:] + "\n"

	changed := []byte("kind: NvSecurityRule\nname: new\n")
	cases := map[string]struct {
		encoding string
		local    []byte
		wantPut  bool
	}{
		"same content":               {encoding: "base64", local: remote},
		"changed content":            {encoding: "base64", local: changed, wantPut: true},
		"large file same content":    {encoding: "none", local: remote},
		"large file changed content": {encoding: "none", local: changed, wantPut: true},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			putCalled := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					switch r.Header.Get("Accept") {
					case "application/vnd.github.raw+json":
						_, _ = w.Write(remote)
						return
					case "application/vnd.github.object+json":
					default:
						// GitHub rejects other media types for files larger than 1 MB.
						w.WriteHeader(http.StatusForbidden)
						return
					}
					resp := gitHubAPI_GetRepoContent_ResponseBody{Sha: "abc", Encoding: tc.encoding}
					if tc.encoding == "base64" {
						resp.Content = encoded
					}
					_ = json.NewEncoder(w).Encode(resp)
				case http.MethodPut:
					putCalled = true
					var body gitHubAPI_PutRepoContent_RequestBody
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.SHA != "abc" {
						t.Errorf("unexpected PUT body: %+v, err: %v", body, err)
					}
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer srv.Close()

			u, _ := url.Parse(srv.URL)
			err := GitHubExport{fileContents: tc.local, exportUrl: u, getUrl: u}.Do()

			if putCalled != tc.wantPut {
				t.Fatalf("PUT called = %v, want %v", putCalled, tc.wantPut)
			}
			if tc.wantPut && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.wantPut && err == nil {
				t.Fatal("expected same-content error, got nil")
			}
		})
	}
}
