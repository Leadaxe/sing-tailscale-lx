package taildrop

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// lx: OnCreate sees the partial file of every receive before its content, on a
// resumed one too, and its error fails the receive.
func TestOnCreate(t *testing.T) {
	directory := t.TempDir()
	var (
		created  int
		refusal  error
		finished []Event
		listed   func() []ReceivedFile
	)
	inbox := &Inbox{
		ctx: context.Background(), logger: logger.NOP(), directory: directory,
		onCreate: func(file *os.File) error {
			created++
			if refusal != nil {
				return refusal
			}
			return file.Chmod(0o640)
		},
		onEvent: func(event Event) {
			if event.Type == EventReceiveFinished {
				finished = append(finished, event)
				for _, file := range listed() {
					if file.Name == event.SavedName && file.SenderID != event.SenderID {
						t.Errorf("%s is listed with the sender %q", file.Name, file.SenderID)
					}
				}
			}
		},
		changed: make(chan struct{}), transfers: make(map[string]*transfer), senderNames: make(map[string]string), senderIDs: make(map[string]string),
		unread: make(map[string]bool), expiry: make(map[string]*time.Timer),
	}
	listed = func() []ReceivedFile {
		files, err := inbox.Files()
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	receive := func(name string, offset int64, content string) error {
		return inbox.receive(&transfer{
			inbox: inbox, name: name, partial: partialName(name, "nSENDER"), senderID: "nSENDER", senderName: "phone",
			offset: offset, size: offset + int64(len(content)),
		}, strings.NewReader(content))
	}
	requireFile := func(name string, content string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || string(data) != content {
			t.Fatalf("%s: %q %v", name, data, err)
		}
		info, _ := os.Stat(filepath.Join(directory, name))
		if info.Mode().Perm() != 0o640 {
			t.Fatalf("%s: mode %v", name, info.Mode())
		}
	}
	if err := receive("new.txt", 0, "content"); err != nil {
		t.Fatal(err)
	}
	requireFile("new.txt", "content")
	if err := os.WriteFile(filepath.Join(directory, partialName("resumed.txt", "nSENDER")), []byte("cont"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := receive("resumed.txt", 4, "ent"); err != nil {
		t.Fatal(err)
	}
	requireFile("resumed.txt", "content")
	if created != 2 || len(finished) != 2 || finished[1].SavedName != "resumed.txt" || finished[1].SenderID != "nSENDER" {
		t.Fatalf("created %d, finished %+v", created, finished)
	}
	refusal = errors.New("no owner")
	if err := receive("refused.txt", 0, "x"); !errors.Is(err, refusal) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "refused.txt")); err == nil {
		t.Fatal("a refused file was kept")
	}
}
