package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockTelegramServer struct {
	mu           sync.Mutex
	sentMessages []tgSendMessageReq
	nextUpdates  []tgUpdate
	answered     []string
	edited       []string
	server       *httptest.Server
}

func newMockTelegramServer(t *testing.T) *mockTelegramServer {
	t.Helper()
	m := &mockTelegramServer{}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var req tgSendMessageReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			m.mu.Lock()
			m.sentMessages = append(m.sentMessages, req)
			msgID := int64(100 + len(m.sentMessages))
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"message_id": msgID},
			})

		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			m.mu.Lock()
			batch := m.nextUpdates
			m.nextUpdates = nil
			m.mu.Unlock()
			if len(batch) == 0 {
				time.Sleep(25 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": batch,
			})

		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.mu.Lock()
			m.answered = append(m.answered, body["text"])
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.mu.Lock()
			if txt, ok := body["text"].(string); ok {
				m.edited = append(m.edited, txt)
			}
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockTelegramServer) waitForSentMessage(t *testing.T) tgSendMessageReq {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		if len(m.sentMessages) > 0 {
			msg := m.sentMessages[len(m.sentMessages)-1]
			m.mu.Unlock()
			return msg
		}
		m.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for Telegram sendMessage")
	return tgSendMessageReq{}
}

func (m *mockTelegramServer) pushCallback(updateID, chatID, messageID int64, data string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextUpdates = append(m.nextUpdates, tgUpdate{
		UpdateID: updateID,
		CallbackQuery: &tgCallbackQuery{
			ID:   "cb-1",
			Data: data,
			Message: &tgMessage{
				MessageID: messageID,
				Chat:      tgChat{ID: chatID},
			},
		},
	})
}

func TestTelegramApproverApproveAndDenyFlows(t *testing.T) {
	mock := newMockTelegramServer(t)

	approver, err := NewTelegramApprover(
		"123456:FAKE_BOT_TOKEN",
		"987654321",
		WithTelegramBaseURL(mock.server.URL),
		WithApprovalTimeout(3*time.Second),
		WithPollTimeoutSeconds(0),
	)
	if err != nil {
		t.Fatalf("NewTelegramApprover failed: %v", err)
	}

	pollCtx, pollCancel := context.WithCancel(context.Background())
	defer pollCancel()
	approver.Start(pollCtx)

	// 1. Approve flow
	resCh := make(chan bool, 1)
	errCh := make(chan error, 1)
	go func() {
		ok, err := approver.RequestApproval(context.Background(), ApprovalRequest{
			AgentID:     "ag-1",
			AgentName:   "finance-bot",
			ServiceName: "stripe",
			Method:      "POST",
			Path:        "/v1/transfers",
			ClientIP:    "10.0.0.5",
			Reason:      "matched approval rule",
		})
		resCh <- ok
		errCh <- err
	}()

	msg := mock.waitForSentMessage(t)
	if len(msg.ReplyMarkup.InlineKeyboard) != 1 || len(msg.ReplyMarkup.InlineKeyboard[0]) != 2 {
		t.Fatalf("expected 2 inline buttons, got %+v", msg.ReplyMarkup)
	}
	approveData := msg.ReplyMarkup.InlineKeyboard[0][0].CallbackData
	if !strings.HasPrefix(approveData, "approve:") {
		t.Fatalf("unexpected approve callback_data: %q", approveData)
	}

	// First send a spoofed callback from an unauthorized chat -> MUST BE IGNORED
	mock.pushCallback(1, 111111111, 101, approveData)
	time.Sleep(60 * time.Millisecond)
	select {
	case <-resCh:
		t.Fatal("unauthorized chat callback must NOT resolve approval")
	default:
	}

	// Now send legitimate callback from configured chat 987654321
	mock.pushCallback(2, 987654321, 101, approveData)

	if err := <-errCh; err != nil {
		t.Fatalf("unexpected error on approve: %v", err)
	}
	if approved := <-resCh; !approved {
		t.Fatal("expected approved=true")
	}

	// 2. Deny flow
	go func() {
		ok, err := approver.RequestApproval(context.Background(), ApprovalRequest{
			AgentID:     "ag-1",
			AgentName:   "finance-bot",
			ServiceName: "stripe",
			Method:      "DELETE",
			Path:        "/v1/customers/cus_123",
		})
		resCh <- ok
		errCh <- err
	}()

	time.Sleep(40 * time.Millisecond)
	mock.mu.Lock()
	denyData := mock.sentMessages[len(mock.sentMessages)-1].ReplyMarkup.InlineKeyboard[0][1].CallbackData
	mock.mu.Unlock()

	mock.pushCallback(3, 987654321, 102, denyData)
	if err := <-errCh; err != nil {
		t.Fatalf("unexpected error on deny: %v", err)
	}
	if approved := <-resCh; approved {
		t.Fatal("expected approved=false on deny")
	}
}

func TestTelegramApproverTimeoutFailsClosed(t *testing.T) {
	mock := newMockTelegramServer(t)

	approver, err := NewTelegramApprover(
		"123456:FAKE_BOT_TOKEN",
		"987654321",
		WithTelegramBaseURL(mock.server.URL),
		WithApprovalTimeout(120*time.Millisecond),
		WithPollTimeoutSeconds(0),
	)
	if err != nil {
		t.Fatalf("NewTelegramApprover failed: %v", err)
	}

	approved, err := approver.RequestApproval(context.Background(), ApprovalRequest{
		AgentName:   "ops-bot",
		ServiceName: "github",
		Method:      "DELETE",
		Path:        "/repos/org/prod",
	})
	if approved {
		t.Fatal("timed-out request must fail closed (approved=false)")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}
