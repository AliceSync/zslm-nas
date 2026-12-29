package host

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestStorageReservation(t *testing.T) {
	for _, mode := range []string{"complete", "cancel", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var gate storageGate
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if !gate.inspect() || gate.inspect() {
					t.Fatal("inspections must be exclusive")
				}
				result := make(chan error, 1)
				go func() { result <- gate.enter(ctx) }()
				synctest.Wait()
				if len(result) != 0 || !errors.Is(gate.enter(ctx), errStorageBusy) {
					t.Fatal("one foreground operation may wait for the inspection")
				}
				switch mode {
				case "complete":
					gate.inspected()
					if err := <-result; err != nil || gate.inspect() || gate.enter(ctx) != errStorageBusy {
						t.Fatal("reservation lost", err)
					}
					gate.leave()
				case "cancel":
					cancel()
					if !errors.Is(<-result, context.Canceled) {
						t.Fatal("cancelled command admitted")
					}
					gate.inspected()
				case "timeout":
					time.Sleep(16 * time.Second)
					if <-result == nil {
						t.Fatal("timed out command admitted")
					}
					gate.inspected()
				}
				if !gate.inspect() {
					t.Fatal("inspection blocked")
				}
				gate.inspected()
				if err := gate.enter(t.Context()); err != nil {
					t.Fatal(err)
				}
				gate.leave()
			})
		})
	}
}
