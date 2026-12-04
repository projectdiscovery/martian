// Copyright 2015 Google Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package log

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
)

type captureWriter struct{ lines []string }

func (w *captureWriter) Write(data []byte, _ levels.Level) {
	w.lines = append(w.lines, string(data))
}

func TestSetLevelFiltersOutput(t *testing.T) {
	defer SetLevel(Error)
	w := &captureWriter{}
	GologgerInstance.SetWriter(w)
	GologgerInstance.SetFormatter(formatter.NewCLI(true))

	tests := []struct {
		level int
		want  []string
	}{
		{Silent, nil},
		{Error, []string{"error test"}},
		{Info, []string{"info test", "error test"}},
		{Debug, []string{"info test", "debug test", "error test"}},
	}
	for _, tt := range tests {
		w.lines = nil
		SetLevel(tt.level)
		Infof("info %s", "test")
		Debugf("debug %s", "test")
		Errorf("error %s", "test")
		if len(w.lines) != len(tt.want) {
			t.Errorf("level %d: got %q, want %q", tt.level, w.lines, tt.want)
			continue
		}
		for i, want := range tt.want {
			if !strings.Contains(w.lines[i], want) {
				t.Errorf("level %d: line %d = %q, want %q", tt.level, i, w.lines[i], want)
			}
		}
	}
}
