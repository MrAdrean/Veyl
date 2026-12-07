package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/veyl/veyl/internal/crypto"
)

const (
	defaultTelegramBaseURL = "https://api.telegram.org"
	defaultApprovalTimeout = 60 * time.Second
	defaultPollTimeoutSec  = 25
)

// TelegramApprover implements Approver using the Telegram Bot API with inline
// Approve/Deny keyboard callbacks and Go channels bounded by context.WithTimeout.
type TelegramApprover struct {
	botToken      string
	chatID        string
	allowedUserID string
	baseURL       string
	timeout       time.Duration
	pollTimeout   int
	client        *http.Client
	pollClient    *http.Client

	mu      sync.Mutex
	pending map[string]*pendingApproval
	offset  int64
}

type pendingApproval struct {
	ch        chan bool
	messageID int64
	summary   string
}

// TelegramOption customizes a TelegramApprover (primarily for testing or custom timeouts).
type TelegramOption func(*TelegramApprover)

// WithTelegramBaseURL overrides the Telegram Bot API base URL.
func WithTelegramBaseURL(u string) TelegramOption {
	return func(t *TelegramApprover) {
		t.baseURL = strings.TrimRight(u, "/")
	}
}

// WithApprovalTimeout overrides the maximum wait duration (default 60s) for human approval.
func WithApprovalTimeout(d time.Duration) TelegramOption {
	return func(t *TelegramApprover) {
		if d > 0 {
			t.timeout = d
		}
	}
}

// WithPollTimeoutSeconds overrides the Telegram getUpdates long-poll timeout in seconds.
func WithPollTimeoutSeconds(sec int) TelegramOption {
	return func(t *TelegramApprover) {
		if sec >= 0 {
			t.pollTimeout = sec
		}
	}
}

// WithAllowedUserID sets the numeric Telegram user ID authorized to click Approve/Deny.
// If unset, it defaults to chatID (which matches the user ID in 1-on-1 private chats and
// fails closed in group chats where chatID is negative).
func WithAllowedUserID(userID string) TelegramOption {
	return func(t *TelegramApprover) {
		if trimmed := strings.TrimSpace(userID); trimmed != "" {
			t.allowedUserID = trimmed
		}
	}
}

// NewTelegramApprover creates a Telegram-backed human-in-the-loop Approver.
func NewTelegramApprover(botToken, chatID string, opts ...TelegramOption) (*TelegramApprover, error) {
	botToken = strings.TrimSpace(botToken)
	chatID = strings.TrimSpace(chatID)
	if botToken == "" || chatID == "" {
		return nil, errors.New("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required")
	}

	t := &TelegramApprover{
		botToken:      botToken,
		chatID:        chatID,
		allowedUserID: chatID,
		baseURL:       defaultTelegramBaseURL,
		timeout:       defaultApprovalTimeout,
		pollTimeout:   defaultPollTimeoutSec,
		client:        &http.Client{Timeout: 10 * time.Second},
		pollClient:    &http.Client{Timeout: 35 * time.Second},
		pending:       make(map[string]*pendingApproval),
	}
	for _, opt := range opts {
		opt(t)
	}
	if t.pollTimeout > 0 {
		t.pollClient.Timeout = time.Duration(t.pollTimeout+10) * time.Second
	}
	return t, nil
}

// Start launches the background Telegram callback_query long-poller until ctx is canceled.
func (t *TelegramApprover) Start(ctx context.Context) {
	go t.pollLoop(ctx)
}

// RequestApproval sends an inline Approve/Deny message to Telegram and blocks the caller
// on a Go channel for up to t.timeout (default 60s) or until ctx is canceled.
func (t *TelegramApprover) RequestApproval(ctx context.Context, req ApprovalRequest) (bool, error) {
	reqID, err := crypto.GenerateID()
	if err != nil {
		return false, fmt.Errorf("generate approval request id: %w", err)
	}
	// Keep callback_data compact (Telegram limit is 64 bytes).
	shortID := reqID[:16]

	summary := formatApprovalSummary(req, t.timeout)
	entry := &pendingApproval{
		ch:      make(chan bool, 1),
		summary: summary,
	}

	t.mu.Lock()
	t.pending[shortID] = entry
	t.mu.Unlock()

	defer func() {
		t.mu.Lock()
		delete(t.pending, shortID)
		t.mu.Unlock()
	}()

	waitCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	msgID, err := t.sendApprovalMessage(waitCtx, shortID, summary)
	if err != nil {
		return false, fmt.Errorf("send telegram approval message: %w", err)
	}

	t.mu.Lock()
	if cur, ok := t.pending[shortID]; ok {
		cur.messageID = msgID
	}
	t.mu.Unlock()

	select {
	case approved := <-entry.ch:
		return approved, nil
	case <-waitCtx.Done():
		// Best-effort update to remove buttons and mark as timed out / canceled.
		statusText := "⏱️ <b>TIMED OUT — Request Denied</b>"
		if errors.Is(ctx.Err(), context.Canceled) {
			statusText = "🚫 <b>CLIENT CANCELED — Request Denied</b>"
		}
		go t.finalizeMessage(msgID, summary+"\n\n"+statusText)
		if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
			return false, context.DeadlineExceeded
		}
		return false, waitCtx.Err()
	}
}

func formatApprovalSummary(req ApprovalRequest, timeout time.Duration) string {
	var b strings.Builder
	b.WriteString("🛡️ <b>Veyl Approval Required</b>\n\n")
	b.WriteString(fmt.Sprintf("<b>Agent:</b> <code>%s</code>\n", html.EscapeString(req.AgentName)))
	b.WriteString(fmt.Sprintf("<b>Service:</b> <code>%s</code>\n", html.EscapeString(req.ServiceName)))
	b.WriteString(fmt.Sprintf("<b>Request:</b> <code>%s %s</code>\n", html.EscapeString(req.Method), html.EscapeString(req.Path)))
	if req.ClientIP != "" {
		b.WriteString(fmt.Sprintf("<b>Client IP:</b> <code>%s</code>\n", html.EscapeString(req.ClientIP)))
	}
	if req.Reason != "" {
		b.WriteString(fmt.Sprintf("<b>Trigger:</b> %s\n", html.EscapeString(req.Reason)))
	}
	if strings.TrimSpace(req.PayloadPreview) != "" {
		b.WriteString(fmt.Sprintf("<b>Payload Preview:</b>\n<pre>%s</pre>\n", html.EscapeString(req.PayloadPreview)))
	}
	b.WriteString(fmt.Sprintf("<b>Expires in:</b> %ds", int(timeout.Seconds())))
	return b.String()
}

// --- Telegram Bot API Wire Types & Calls ---

type tgInlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

type tgInlineKeyboardMarkup struct {
	InlineKeyboard [][]tgInlineButton `json:"inline_keyboard"`
}

type tgSendMessageReq struct {
	ChatID      string                 `json:"chat_id"`
	Text        string                 `json:"text"`
	ParseMode   string                 `json:"parse_mode"`
	ReplyMarkup tgInlineKeyboardMarkup `json:"reply_markup"`
}

type tgSendMessageResp struct {
	OK     bool `json:"ok"`
	Result struct {
		MessageID int64 `json:"message_id"`
	} `json:"result"`
	Description string `json:"description"`
}

type tgGetUpdatesResp struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
}

type tgUser struct {
	ID int64 `json:"id"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    *tgUser    `json:"from,omitempty"`
	Data    string     `json:"data"`
	Message *tgMessage `json:"message,omitempty"`
}

type tgMessage struct {
	MessageID int64  `json:"message_id"`
	Chat      tgChat `json:"chat"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

func (t *TelegramApprover) endpoint(method string) string {
	return fmt.Sprintf("%s/bot%s/%s", t.baseURL, t.botToken, method)
}

func (t *TelegramApprover) sendApprovalMessage(ctx context.Context, reqID, text string) (int64, error) {
	payload := tgSendMessageReq{
		ChatID:    t.chatID,
		Text:      text,
		ParseMode: "HTML",
		ReplyMarkup: tgInlineKeyboardMarkup{
			InlineKeyboard: [][]tgInlineButton{
				{
					{Text: "✅ Approve", CallbackData: "approve:" + reqID},
					{Text: "❌ Deny", CallbackData: "deny:" + reqID},
				},
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint("sendMessage"), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := t.client.Do(httpReq)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	var parsed tgSendMessageResp
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return 0, fmt.Errorf("decode sendMessage response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || !parsed.OK {
		return 0, fmt.Errorf("telegram sendMessage failed (status=%d): %s", resp.StatusCode, parsed.Description)
	}
	return parsed.Result.MessageID, nil
}

func (t *TelegramApprover) pollLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		if err := t.pollOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			// Never log botToken (err from http.Client may contain URL with token; sanitize).
			log.Printf("telegram poller error: %s", t.redactToken(err.Error()))
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

func (t *TelegramApprover) pollOnce(ctx context.Context) error {
	payload := map[string]any{
		"offset":          t.offset,
		"timeout":         t.pollTimeout,
		"allowed_updates": []string{"callback_query"},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint("getUpdates"), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.pollClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var updates tgGetUpdatesResp
	if err := json.NewDecoder(resp.Body).Decode(&updates); err != nil {
		return fmt.Errorf("decode getUpdates response: %w", err)
	}
	if !updates.OK {
		return fmt.Errorf("telegram getUpdates returned ok=false (status=%d)", resp.StatusCode)
	}

	for _, u := range updates.Result {
		if u.UpdateID >= t.offset {
			t.offset = u.UpdateID + 1
		}
		if u.CallbackQuery != nil {
			t.handleCallback(u.CallbackQuery)
		}
	}
	return nil
}

func (t *TelegramApprover) handleCallback(cb *tgCallbackQuery) {
	// Strict chat and approver identity check:
	// 1. Callback must originate from the configured TELEGRAM_CHAT_ID.
	// 2. Callback sender (cb.From.ID) must match the configured allowed user ID
	//    so other members in a group chat cannot tap Approve.
	if cb.Message == nil || strconv.FormatInt(cb.Message.Chat.ID, 10) != t.chatID {
		go t.answerCallback(cb.ID, "Unauthorized chat")
		return
	}
	if cb.From == nil || strconv.FormatInt(cb.From.ID, 10) != t.allowedUserID {
		go t.answerCallback(cb.ID, "Unauthorized approver")
		return
	}

	parts := strings.SplitN(cb.Data, ":", 2)
	if len(parts) != 2 {
		go t.answerCallback(cb.ID, "Invalid action")
		return
	}
	action, reqID := parts[0], parts[1]
	if action != "approve" && action != "deny" {
		go t.answerCallback(cb.ID, "Unknown action")
		return
	}

	t.mu.Lock()
	entry, ok := t.pending[reqID]
	if ok {
		delete(t.pending, reqID)
	}
	t.mu.Unlock()

	if !ok {
		go t.answerCallback(cb.ID, "Request already resolved or expired")
		return
	}

	approved := action == "approve"
	select {
	case entry.ch <- approved:
	default:
	}

	if approved {
		go t.answerCallback(cb.ID, "Approved — forwarding request")
		go t.finalizeMessage(cb.Message.MessageID, entry.summary+"\n\n✅ <b>APPROVED</b>")
	} else {
		go t.answerCallback(cb.ID, "Denied — request blocked")
		go t.finalizeMessage(cb.Message.MessageID, entry.summary+"\n\n❌ <b>DENIED</b>")
	}
}

func (t *TelegramApprover) answerCallback(callbackID, text string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	body, _ := json.Marshal(map[string]string{
		"callback_query_id": callbackID,
		"text":              text,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint("answerCallbackQuery"), bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if resp, err := t.client.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

func (t *TelegramApprover) finalizeMessage(messageID int64, text string) {
	if messageID == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	body, _ := json.Marshal(map[string]any{
		"chat_id":    t.chatID,
		"message_id": messageID,
		"text":       text,
		"parse_mode": "HTML",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint("editMessageText"), bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if resp, err := t.client.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

func (t *TelegramApprover) redactToken(s string) string {
	if t.botToken == "" {
		return s
	}
	return strings.ReplaceAll(s, t.botToken, "[REDACTED]")
}
