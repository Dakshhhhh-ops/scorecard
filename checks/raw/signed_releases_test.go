// Copyright 2026 OpenSSF Scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package raw

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.uber.org/mock/gomock"

	"github.com/ossf/scorecard/v5/checker"
	mockrepo "github.com/ossf/scorecard/v5/clients/mockclients"
	"github.com/ossf/scorecard/v5/internal/packageclient"
)

func TestSignedReleasesPackageProvenance(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		want []checker.ProjectPackage
	}{
		{
			name: "npm SLSA provenance",
			body: `{"versions": [
				{"versionKey": {"system": "NPM", "name": "app", "version": "1.0.0"},
				 "slsaProvenances": [{"sourceRepository": "https://github.com/owner/repo", "commit": "abc", "verified": true}]}
			]}`,
			want: []checker.ProjectPackage{
				{System: "NPM", Name: "app", Version: "1.0.0", Provenance: checker.PackageProvenance{Commit: "abc", IsVerified: true}},
			},
		},
		{
			name: "PyPI attestation for this repo",
			body: `{"versions": [
				{"versionKey": {"system": "PYPI", "name": "app", "version": "1.0.0"},
				 "slsaProvenances": [],
				 "attestations": [{"type": "https://docs.pypi.org/attestations/publish/v1",
				   "sourceRepository": "https://github.com/Owner/Repo", "commit": "def", "verified": true}],
				 "relationProvenance": "PYPI_PUBLISH_ATTESTATION"}
			]}`,
			want: []checker.ProjectPackage{
				{System: "PYPI", Name: "app", Version: "1.0.0", Provenance: checker.PackageProvenance{Commit: "def", IsVerified: true}},
			},
		},
		{
			name: "PyPI attestation not verified or for another repo",
			body: `{"versions": [
				{"versionKey": {"system": "PYPI", "name": "app", "version": "1.0.0"},
				 "attestations": [{"sourceRepository": "https://github.com/owner/repo", "commit": "a", "verified": false}]},
				{"versionKey": {"system": "PYPI", "name": "app", "version": "2.0.0"},
				 "attestations": [{"sourceRepository": "https://github.com/other/repo", "commit": "b", "verified": true}]}
			]}`,
			want: []checker.ProjectPackage{
				{System: "PYPI", Name: "app", Version: "1.0.0"},
				{System: "PYPI", Name: "app", Version: "2.0.0"},
			},
		},
		{
			name: "Go module versions are skipped",
			body: `{"versions": [
				{"versionKey": {"system": "GO", "name": "github.com/owner/repo", "version": "v0.0.0-20240101000000-abcdef123456"},
				 "relationProvenance": "GO_ORIGIN"},
				{"versionKey": {"system": "PYPI", "name": "app", "version": "1.0.0"},
				 "relationProvenance": "UNVERIFIED_METADATA"}
			]}`,
			want: []checker.ProjectPackage{
				{System: "PYPI", Name: "app", Version: "1.0.0"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var versions packageclient.ProjectPackageVersions
			if err := json.Unmarshal([]byte(tt.body), &versions); err != nil {
				t.Fatal(err)
			}
			ctrl := gomock.NewController(t)
			repoClient := mockrepo.NewMockRepoClient(ctrl)
			repoClient.EXPECT().ListReleases().Return(nil, nil)
			repo := mockrepo.NewMockRepo(ctrl)
			repo.EXPECT().Host().Return("github.com").AnyTimes()
			repo.EXPECT().Path().Return("owner/repo").AnyTimes()
			pkgClient := mockrepo.NewMockProjectPackageClient(ctrl)
			pkgClient.EXPECT().GetProjectPackageVersions(gomock.Any(), "github.com", "owner/repo").Return(&versions, nil)

			got, err := SignedReleases(&checker.CheckRequest{
				Ctx:           context.Background(),
				RepoClient:    repoClient,
				Repo:          repo,
				ProjectClient: pkgClient,
			})
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got.Packages); diff != "" {
				t.Errorf("packages mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSameRepo(t *testing.T) {
	t.Parallel()
	tests := []struct {
		url  string
		want bool
	}{
		{"https://github.com/owner/repo", true},
		{"https://github.com/Owner/Repo.git", true},
		{"https://github.com/owner/repo/", true},
		{"https://github.com/owner/repo-release", false},
		{"https://gitlab.com/owner/repo", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := sameRepo(tt.url, "github.com/owner/repo"); got != tt.want {
			t.Errorf("sameRepo(%q) = %v, want %v", tt.url, got, tt.want)
		}
	}
}
