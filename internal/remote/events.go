package remote

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

type StreamEvent struct {
	Seq  int64     `json:"seq"`
	Type string    `json:"type"`
	At   time.Time `json:"at"`
	Data any       `json:"data"`
}

type EventHub struct {
	mu      sync.RWMutex
	seq     int64
	history []StreamEvent
	subs    map[chan StreamEvent]string
}

func NewEventHub() *EventHub {
	return &EventHub{
		history: make([]StreamEvent, 0, 128),
		subs:    map[chan StreamEvent]string{},
	}
}

func (h *EventHub) CurrentSeq() int64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.seq
}

func (h *EventHub) Publish(eventType string, data any) StreamEvent {
	h.mu.Lock()
	h.seq++
	ev := StreamEvent{
		Seq:  h.seq,
		Type: eventType,
		At:   time.Now().UTC(),
		Data: data,
	}
	if len(h.history) >= 128 {
		copy(h.history, h.history[1:])
		h.history[len(h.history)-1] = ev
	} else {
		h.history = append(h.history, ev)
	}
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
	h.mu.Unlock()
	return ev
}

func (h *EventHub) Subscribe(afterSeq int64) (chan StreamEvent, []StreamEvent, int64, func()) {
	return h.SubscribeDevice(afterSeq, "")
}

func (h *EventHub) SubscribeDevice(afterSeq int64, deviceID string) (chan StreamEvent, []StreamEvent, int64, func()) {
	ch := make(chan StreamEvent, 64)
	h.mu.Lock()
	curSeq := h.seq
	var backlog []StreamEvent
	if afterSeq > 0 {
		for _, ev := range h.history {
			if ev.Seq > afterSeq && ev.Type != "state_sync" && ev.Type != "peers" {
				backlog = append(backlog, ev)
			}
		}
	}
	h.subs[ch] = deviceID
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if _, ok := h.subs[ch]; ok {
				delete(h.subs, ch)
				close(ch)
			}
			h.mu.Unlock()
		})
	}
	return ch, backlog, curSeq, cancel
}

func (h *EventHub) DisconnectDevice(deviceID string) int {
	if deviceID == "" {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	closed := 0
	for ch, id := range h.subs {
		if id == deviceID {
			delete(h.subs, ch)
			close(ch)
			closed++
		}
	}
	return closed
}

func (h *EventHub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}

func writeSSE(w http.ResponseWriter, flusher http.Flusher, ev StreamEvent) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if ev.Seq > 0 {
		if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, payload); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, payload); err != nil {
			return err
		}
	}
	flusher.Flush()
	return nil
}
