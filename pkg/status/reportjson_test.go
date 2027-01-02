/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package status

import (
	"bytes"
	"context"
	"encoding/json"
	"go/build"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	budgetv1alpha1 "k3sm.io/apis/budget/v1alpha1"
	"k3sm.io/k3sm/pkg/dataroot"
)

// plainReport is a report with no extra block. Some of its optional fields are set
// and some are not, and its details carry characters that encoding/json escapes.
func plainReport() Report {
	return Report{
		SchemaVersion: SchemaVersion,
		Capabilities:  Capabilities(),
		Verdict:       VerdictDegraded,
		Role:          dataroot.RoleServer,
		Summary:       "1/1 nodes ready",
		Rows: []Row{
			{Name: RowInstall, State: StateOK, Severity: SeverityOK, Detail: "a <b> & \"c\"", Wide: map[string]string{"role": "server", "binary": "/Library/k3sm/k3sm"}},
			{Name: RowKubeconfig, State: StateMissing, Severity: SeverityWarn, Detail: "no k3sm context · none", Remedy: "k3sm kubeconfig --write"},
		},
		Next:           []string{"k3sm kubeconfig --write"},
		Workers:        &[]Worker{},
		Budget:         &budgetv1alpha1.NodeBudgetStatus{NodeBudgetObservation: budgetv1alpha1.NodeBudgetObservation{Level: budgetv1alpha1.LevelOK, Admit: true}},
		ImageMigration: &Row{Name: "never encoded"},
		Version:        goldenVersion,
		Host:           goldenHost,
		Timestamp:      goldenTime,
	}
}

// TestReportJSONUnchangedWithoutExtras pins the bytes of a report with no extra
// block: the order of the fields, the ones left out, the escaping and the
// indentation. The golden is written by hand from the struct tags, not generated.
func TestReportJSONUnchangedWithoutExtras(t *testing.T) {
	t.Parallel()
	rep := plainReport()
	raw, err := os.ReadFile(filepath.Join("testdata", "report_without_extras.json"))
	if err != nil {
		t.Fatal(err)
	}
	golden := bytes.TrimSuffix(raw, []byte("\n"))
	var compact bytes.Buffer
	if err := json.Compact(&compact, golden); err != nil {
		t.Fatal(err)
	}
	// A frame of the status stream holds the report by pointer.
	type frame struct {
		Report *Report `json:"report,omitempty"`
	}
	indented := func(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
	for _, tc := range []struct {
		name   string
		encode func(any) ([]byte, error)
		value  any
		want   string
	}{
		{"indented", indented, rep, string(golden)},
		{"indented, without the method", indented, reportFields(rep), string(golden)},
		{"compact", json.Marshal, rep, compact.String()},
		{"by pointer in a frame", json.Marshal, frame{Report: &rep}, `{"report":` + compact.String() + `}`},
		{"no report in a frame", json.Marshal, frame{}, `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := tc.encode(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("encodes as\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// fakeExtra is an extra block with a text row.
type fakeExtra struct{ name string }

func (x fakeExtra) key() string      { return x.name }
func (x fakeExtra) value() any       { return map[string]string{"a": "<b>"} }
func (x fakeExtra) row() (Row, bool) { return Row{Name: x.name, State: StateOK}, true }

// TestReportExtrasCompose holds that several extra blocks sit between the budget and the
// version in order, with every other byte of the report as it is without them, and that
// each has its line on the text screen.
func TestReportExtrasCompose(t *testing.T) {
	t.Parallel()
	rep := plainReport()
	plain := marshal(t, rep)
	const version = `"version":{`
	if n := strings.Count(plain, version); n != 1 {
		t.Fatalf("the report carries %d version objects, want 1:\n%s", n, plain)
	}
	rep.extras = []reportExtra{fakeExtra{"firstBlock"}, fakeExtra{"secondBlock"}}
	want := strings.Replace(plain, version, `"firstBlock":{"a":"\u003cb\u003e"},"secondBlock":{"a":"\u003cb\u003e"},`+version, 1)
	if got := marshal(t, rep); got != want {
		t.Errorf("the report encodes as\n%s\nwant\n%s", got, want)
	}
	screen := Render(rep, Style{})
	first, second := strings.Index(screen, "firstBlock"), strings.Index(screen, "secondBlock")
	if first < 0 || second < first {
		t.Errorf("the screen does not show both blocks in order:\n%s", screen)
	}
}

// TestReportOfPlainBuildHasNoExtras holds that a build with no development flag adds no
// block to a server's report, neither a JSON key nor a line on the text screen. In a build
// with a flag it only holds that no source file adds one without a flag.
func TestReportOfPlainBuildHasNoExtras(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	plain := build.Default
	plain.BuildTags = nil
	flagged := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(source, []byte("extraCollectors = append(")) {
			continue
		}
		flagged++
		built, err := plain.MatchFile(".", name)
		if err != nil {
			t.Fatal(err)
		}
		if built {
			t.Errorf("%s adds a block to the report of a build with no flag", name)
		}
	}
	if flagged == 0 {
		t.Error("no source file adds a block, so this test looks for the wrong text")
	}
	if len(extraCollectors) > 0 {
		return // a build with a flag
	}

	rep := contractServer(t, "launchctl_netd_running.txt", "launchctl_netd_running.txt", healthyKube(), nil).Collect(context.Background())
	if rows := rep.extraRows(); len(rows) > 0 {
		t.Errorf("the screen has extra lines: %+v", rows)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal([]byte(marshal(t, rep)), &got); err != nil {
		t.Fatal(err)
	}
	for _, field := range reflect.VisibleFields(reflect.TypeFor[Report]()) {
		key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		delete(got, key)
	}
	for key := range got {
		t.Errorf("the report has the key %q, which is no field of Report", key)
	}
}
