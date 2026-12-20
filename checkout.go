package main

import (
	"math/rand"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// pollMaxAttempts is the number of PollForReceipt attempts.
	// Python parity: shp.py 6445 (for poll_n in range(1, 9)).
	pollMaxAttempts = 12

	// pollWallClockLimit caps the total time spent polling one receipt.
	// Python parity: shp.py 6448 (60s guard -> STATUS_RETRY).
	pollWallClockLimit = 60 * time.Second

	// pollRetryDelay is the wait between two polls.
	pollRetryDelay = 1 * time.Second

	// poll3DSBypassed is the marker the Python puts into the status code
	// when the frictionless 3DS bypass advanced the receipt.
	// Python parity: shp.py 6526 (statusCode = "3DS_BYPASSED").
	poll3DSBypassed = "3DS_BYPASSED"

	// pollInventoryFailure is the code of an inventory reservation failure.
	// A site-side dead end, not a bank verdict.
	pollInventoryFailure = "INVENTORY_FAILURE"
)

// submitTokenAlphabet is the alphabet of the random attempt-token suffix.
// Mirrors Python string.ascii_lowercase + string.digits.
const submitTokenAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// submitTokenSuffixLen is the length of the random attempt-token suffix.
// Python: random.choices(string.ascii_lowercase + string.digits, k=10).
const submitTokenSuffixLen = 10

// 3DS bypass outcomes (port of _attempt_3ds_bypass, shp.py 3311-3342).
const (
	// poll3DSFrictionlessOK -- the ACS answered 2xx without a challenge form.
	poll3DSFrictionlessOK = "FRICTIONLESS_OK"
	// poll3DSFrictionlessFail -- the ACS answered 4xx / 5xx.
	poll3DSFrictionlessFail = "FRICTIONLESS_FAIL"
	// poll3DSChallengeHTML -- the ACS answered with a challenge form.
	poll3DSChallengeHTML = "CHALLENGE_HTML"
)

// genAttemptToken builds the per-attempt submit token.
//
// Port of gen_attempt_token (shp.py 1622-1624):
//
//	sfx = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
//	return f"{checkout_token}-{sfx}"
//
// The result is "<checkoutToken>-<10 random lowercase alphanumerics>".
func genAttemptToken(checkoutToken string) string {
	var b [submitTokenSuffixLen]byte
	for i := range b {
		b[i] = submitTokenAlphabet[rand.Intn(len(submitTokenAlphabet))]
	}
	return checkoutToken + "-" + string(b[:])
}

// pollOutcome is the verdict of a receipt poll.
type pollOutcome struct {
	RType    string        // the receipt __typename (ProcessedReceipt, FailedReceipt, ...)
	Code     string        // the machine readable code, when there is one
	Message  string        // the human readable message, when there is one
	Charge   bool          // the order went through
	Approved bool          // the bank answered -> the card is live
	OTP      bool          // an offsite / 3DS challenge is pending
	BotBlock bool          // an anti-bot challenge
	Retry    bool          // no verdict yet, a retry is meaningful
	Delay    time.Duration // the poll delay the seller asked for
}

// submitError is one error from a submitForCompletion errors[] array.
type submitError struct {
	Code         string
	Localized    string
	NonLocalized string
}

// collectSubmitErrors extracts the errors[] of a submitForCompletion response.
//
// The errors live in data.submitForCompletion.errors[]; a negotiate response
// carries the same shape in data.session.negotiate.errors[].
func collectSubmitErrors(body string) []submitError {
	d := geoJSONDecode(body)
	if d == nil {
		return nil
	}
	raw := geoNavSlice(d, "data", "submitForCompletion", "errors")
	if len(raw) == 0 {
		raw = geoNavSlice(d, "data", "session", "negotiate", "errors")
	}
	if len(raw) == 0 {
		return nil
	}
	out := make([]submitError, 0, len(raw))
	for _, e := range raw {
		em, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		code := submitStringField(em, "code", "errorCode")
		// Some rejections nest the machine readable code in message.code
		// (Python: _e0.get("code") or _e0.get("message", {}).get("code")).
		// Losing it turned a named, recoverable rejection into an
		// unconditional fail.
		if code == "" {
			if msg, ok := em["message"].(map[string]interface{}); ok {
				code = submitStringField(msg, "code")
			}
		}
		out = append(out, submitError{
			Code:         code,
			Localized:    submitStringField(em, "localizedMessage"),
			NonLocalized: submitStringField(em, "nonLocalizedMessage"),
		})
	}
	return out
}

// pollReTypename matches the __typename of a receipt in a response body.
// Port of ex_poll_rtype (shp.py 3135-3139).
var pollReTypename = regexp.MustCompile(`"__typename"\s*:\s*"(WaitingReceipt|ProcessingReceipt|FailedReceipt|SuccessfulReceipt|ProcessedReceipt|ActionRequiredReceipt)"`)

// pollReceiptMap returns the receipt object of a poll (or submit) body.
//
// The Python extractors tolerate three shapes and so does this one:
// data.receipt, data.submitForCompletion.receipt, data.pollForReceipt.receipt.
func pollReceiptMap(body string) map[string]interface{} {
	d := geoJSONDecode(body)
	if d == nil {
		return nil
	}
	data := geoNavMap(d, "data")
	if data == nil {
		return nil
	}
	if r := geoNavMap(data, "receipt"); len(r) > 0 {
		return r
	}
	if r := geoNavMap(data, "submitForCompletion", "receipt"); len(r) > 0 {
		return r
	}
	if r := geoNavMap(data, "pollForReceipt", "receipt"); len(r) > 0 {
		return r
	}
	return nil
}

// submitStringField returns the first non-empty string stored under one of the
// given keys.
func submitStringField(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok {
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	return ""
}

// pollReceiptType returns the __typename of the receipt in a body.
//
// JSON navigation first (immune to truncation), the receipt-typename regex
// as the fallback for bodies that could not be parsed.
func pollReceiptType(body string) string {
	if r := pollReceiptMap(body); r != nil {
		if t := geoNavString(r, "__typename"); t != "" {
			return t
		}
	}
	if m := pollReTypename.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

// submitRecovery is the decision the submit stage takes after a rejection.
type submitRecovery int

const (
	// submitRecoverNone -- no decision (the response carried no errors).
	submitRecoverNone submitRecovery = iota
	// submitRecoverRetryToken -- wait, take a fresh attempt token, resubmit
	// with the payload as-is.
	submitRecoverRetryToken
	// submitRecoverRefreshFlex -- refresh the payment-flexibility id, resubmit.
	submitRecoverRefreshFlex
	// submitRecoverRefreshPMI -- refresh the payment method identifier, resubmit.
	submitRecoverRefreshPMI
	// submitRecoverRefreshFinger -- refresh the transformer fingerprint, resubmit.
	submitRecoverRefreshFinger
	// submitRecoverRefreshTaxes -- refresh taxes-included flag + total, resubmit.
	submitRecoverRefreshTaxes
	// submitRecoverRepropose -- re-run the proposal sequence, resubmit.
	submitRecoverRepropose
	// submitRecoverFail -- surface the code, no in-session retry.
	submitRecoverFail
)

// pollReceipt classifies a poll response body.
//
// Port of ex_poll_code (shp.py 3141-3165) plus the FailedReceipt classifier
// of _handle_failed_receipt (shp.py 4525-4600).
//
//	ProcessedReceipt / SuccessfulReceipt -> Charge
//	FailedReceipt                        -> Approved / Retry / BotBlock
//	ActionRequiredReceipt                -> OTP / BotBlock
//	ProcessingReceipt / WaitingReceipt   -> Retry
//	nothing usable                       -> Retry
func pollReceipt(body string) pollOutcome {
	out := pollOutcome{}
	out.RType = pollReceiptType(body)
	receipt := pollReceiptMap(body)

	switch out.RType {
	case "ProcessedReceipt", "SuccessfulReceipt":
		out.Charge = true
		out.Code = "ORDER_PLACED"
		return out

	case "FailedReceipt":
		pe := geoNavMap(receipt, "processingError")
		out.Code = pollFailCode(receipt, pe, body)
		out.Message = pollReceiptMessage(pe, body)

		// Inventory reservation failure: a site-side dead end. The bank was
		// never asked, so this is not a card verdict.
		if pollIsInventoryFailure(pe, body) {
			out.Code = pollInventoryFailure
			out.Approved = false
			return out
		}

		switch {
		case isCodeApproved(out.Code):
			// The bank answered and rejected the payment for a named reason:
			// the card exists.
			out.Approved = true
		case isCodeNeverDeclined(out.Code):
			// The bank was never contacted, so there is no verdict to give.
			out.Retry = true
		case isCodeBotDetect(out.Code):
			out.BotBlock = true
		default:
			// Only a named, non-generic code proves the bank answered.
			// Missing/generic codes are infrastructure/unlabelled failures:
			// keep them retryable instead of reporting a fake approval with
			// Response CARD_DECLINED.
			if c := normalizeStatusCode(out.Code); c == "" || genericCodes[c] {
				out.Retry = true
			} else {
				out.Approved = true
			}
		}
		return out

	case "ActionRequiredReceipt":
		action := pollActionType(body)
		if action == "CARD_DECLINED" || apiIsBotDetect(action) {
			// A captcha challenge is an anti-bot block, never an approved OTP.
			out.BotBlock = true
			out.Code = action
			return out
		}
		// A 3DS / offsite challenge: the bank wants verification.
		out.OTP = true
		out.Code = action
		return out

	case "ProcessingReceipt", "WaitingReceipt":
		out.Retry = true
		out.Delay = pollDelay(body)
		return out
	}

	// Nothing usable in the body: no verdict yet.
	out.Retry = true
	out.Delay = pollDelay(body)
	return out
}

// submitThrottleCodes are the rate-limit codes of a rejected submit. Shopify
// usually answers a rate limited submit with the Throttled result type (which
// the caller retries); the same condition can also surface as a plain
// SubmitRejected error code, which must not be turned into a decline.
var submitThrottleCodes = map[string]bool{
	"TOOMANYREQUESTS":   true,
	"THROTTLED":         true,
	"TOO_MANY_REQUESTS": true,
	"RATE_LIMITED":      true,
}

// classifySubmitErrors maps the submit errors to a recovery action.
//
// Port of the dispatch of the Python submit loop (shp.py 5980-6258):
//
//	rate limiting                                              -> retry
//	PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT + WAITING_PENDING_TERMS -> retry
//	WAITING_PENDING_TERMS alone                                 -> retry
//	PAYMENTS_PAYMENT_FLEXIBILITY_TERMS_ID_MISMATCH              -> refresh flex id
//	INVALID_PAYMENT_METHOD                                       -> refresh PMI
//	ARTIFACT_DISSATISFACTION                                      -> refresh fingerprint
//	TAX_NEW_TAX_MUST_BE_ACCEPTED                                  -> refresh taxes
//	PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT                          -> refresh taxes
//	PAYMENTS_TERMS_CHANGED / DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED
//	/ DELIVERY_DELIVERY_LINE_DETAIL_CHANGED                       -> repropose
//	never declined codes                                          -> retry
//	bot detect codes                                              -> fail
//	everything else                                               -> fail
//
// The second return value is the first machine readable code of the response,
// empty when the response carried no usable code.
func classifySubmitErrors(errs []submitError) (submitRecovery, string) {
	if len(errs) == 0 {
		return submitRecoverNone, ""
	}
	codes := make(map[string]bool, len(errs))
	raw := ""
	for _, e := range errs {
		c := normalizeStatusCode(e.Code)
		if c == "" {
			continue
		}
		codes[c] = true
		if raw == "" {
			raw = e.Code
		}
	}
	// The deciding code is the first one that actually carries a code. An
	// error object with only a message used to shadow every later, named
	// error - a recoverable rejection then looked like an unknown dead end.
	first := normalizeStatusCode(raw)
	if raw == "" {
		raw = errs[0].NonLocalized
	}
	if raw == "" {
		raw = errs[0].Localized
	}

	// Shopify rate limited the submit: sleep and resubmit with a fresh
	// attempt token.
	for c := range codes {
		if submitThrottleCodes[c] {
			return submitRecoverRetryToken, raw
		}
	}
	// The seller's delivery-policy computation had not finished, so the total
	// was necessarily incomplete - not a bad amount. Honour the poll hint,
	// re-accumulate and resubmit. WAITING_PENDING_TERMS can arrive alone (the
	// Python reference documents exactly that shape), and "still computing"
	// is never a verdict.
	if codes["PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT"] && codes["WAITING_PENDING_TERMS"] {
		return submitRecoverRetryToken, raw
	}
	if codes["WAITING_PENDING_TERMS"] {
		return submitRecoverRetryToken, raw
	}

	switch first {
	case "PAYMENTS_PAYMENT_FLEXIBILITY_TERMS_ID_MISMATCH":
		return submitRecoverRefreshFlex, raw
	case "INVALID_PAYMENT_METHOD":
		return submitRecoverRefreshPMI, raw
	case "ARTIFACT_DISSATISFACTION":
		return submitRecoverRefreshFinger, raw
	case "TAX_NEW_TAX_MUST_BE_ACCEPTED":
		return submitRecoverRefreshTaxes, raw
	case "PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT":
		// The seller's own totals moved (or its tax/duty computation landed
		// late): re-read them from this response and resubmit once instead of
		// reporting the negotiation signal as a card verdict.
		return submitRecoverRefreshTaxes, raw
	case "PAYMENTS_TERMS_CHANGED", "DELIVERY_STRATEGY_CONDITIONS_NOT_SATISFIED",
		"DELIVERY_DELIVERY_LINE_DETAIL_CHANGED":
		return submitRecoverRepropose, raw
	}

	// The bank was never contacted, so a retry is meaningful.
	if isCodeNeverDeclined(first) {
		return submitRecoverRetryToken, raw
	}
	// Anti-bot block anywhere in the response: reported as a decline, the raw
	// code never leaks. Checked across all codes so a captcha hidden behind a
	// fixable code cannot burn the remaining attempts.
	for c := range codes {
		if isCodeBotDetect(c) {
			return submitRecoverFail, raw
		}
	}
	return submitRecoverFail, raw
}

// pollIsInventoryFailure reports whether a FailedReceipt carries an
// inventory reservation failure.
//
// Python parity: shp.py 4534 (the marker is searched in the whole body).
func pollIsInventoryFailure(pe map[string]interface{}, body string) bool {
	if strings.Contains(body, "InventoryReservationFailure") {
		return true
	}
	return strings.EqualFold(geoNavString(pe, "__typename"), "InventoryReservationFailure")
}

// pollReProcErrCode matches the code of a processingError block in a body that
// could not be parsed.
var pollReProcErrCode = regexp.MustCompile(`(?s)"processingError"\s*:\s*\{[^}]*"code"\s*:\s*"([^"]+)"`)

// pollFailCode extracts the machine readable code of a FailedReceipt.
//
// Port of the extraction half of _extract_fail_code (shp.py 4510-4516): the
// parsed processingError first (immune to nesting and truncation), then the
// receipt itself, then the processingError regex for bodies that could not be
// parsed. Without the fallbacks a rejection whose code sits outside
// processingError.code would arrive as "" and be classified as "the seller
// named no reason" - i.e. an unlabelled verdict instead of the real code.
func pollFailCode(receipt, pe map[string]interface{}, body string) string {
	if c := geoNavString(pe, "code"); c != "" {
		return c
	}
	if c := geoNavString(receipt, "code"); c != "" {
		return c
	}
	if m := pollReProcErrCode.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

// pollReceiptMessage extracts the human readable message of a receipt body.
//
// Port of ex_poll_msg (shp.py 3167-3180): messageUntranslated first, then
// localizedMessage, then the processingError message, then any message.
func pollReceiptMessage(pe map[string]interface{}, body string) string {
	if pe != nil {
		if m := geoNavString(pe, "messageUntranslated"); m != "" {
			return m
		}
		if m := geoNavString(pe, "message"); m != "" {
			return m
		}
	}
	if m := pollReMsgUntranslated.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	if m := pollReMsgLocalized.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	if m := pollReMsgProcessing.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	if m := pollReMsgAny.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

var (
	// pollReMsgUntranslated matches the untranslated processing error message.
	pollReMsgUntranslated = regexp.MustCompile(`"messageUntranslated"\s*:\s*"([^"]+)"`)
	// pollReMsgLocalized matches a localized GraphQL message.
	pollReMsgLocalized = regexp.MustCompile(`"localizedMessage"\s*:\s*"([^"]+)"`)
	// pollReMsgProcessing matches the message of a processingError block.
	pollReMsgProcessing = regexp.MustCompile(`(?s)"processingError"\s*:\s*\{[^}]*"message"\s*:\s*"([^"]+)"`)
	// pollReMsgAny matches any message field.
	pollReMsgAny = regexp.MustCompile(`"message"\s*:\s*"([^"]+)"`)
)

// submitHasPendingTerms reports whether the errors carry a pending-terms
// state, i.e. the seller is still computing a term (WAITING_PENDING_TERMS,
// optionally alongside PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT).
func submitHasPendingTerms(errs []submitError) bool {
	for _, e := range errs {
		if normalizeStatusCode(e.Code) == "WAITING_PENDING_TERMS" {
			return true
		}
	}
	return false
}

// pollActionType returns the action type of an ActionRequiredReceipt.
//
// Port of ex_action_type (shp.py 3182-3236): a captcha challenge maps to
// CARD_DECLINED, a 3DS / offsite challenge maps to OTP_REQUIRED.
func pollActionType(body string) string {
	return apiExActionType(body)
}

// pollOffsiteURL returns the offsite redirect URL of an action.
//
// Port of ex_offsite_url (shp.py 3251-3284). JSON navigation first, then the
// two regex fallbacks for fragmentary bodies.
func pollOffsiteURL(body string) string {
	if r := pollReceiptMap(body); r != nil {
		if u := geoNavString(r, "action", "url"); u != "" {
			return u
		}
	}
	if m := pollReOffsite.FindStringSubmatch(body); m != nil {
		// offsiteRedirect is only the type marker ("CompletePaymentChallenge").
		return m[2]
	}
	if m := pollReActionURL.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

// submitReTransformerFingerprint matches the seller proposal's
// transformerFingerprintV2 value, verbatim.
var submitReTransformerFingerprint = regexp.MustCompile(`"transformerFingerprintV2"\s*:\s*(null|"((?:[^"\\]|\\.)*)")`)

// submitTransformerFingerprint extracts the transformer fingerprint from a
// submit body.
//
// Port of ex_transformer_fingerprint (shp.py 2720-2736). The fingerprint is
// only revealed by the seller at submit time, so this is the only place it
// can be learned. A null or absent value yields "" so the caller can leave
// the field out of the payload entirely.
func submitTransformerFingerprint(body string) string {
	m := submitReTransformerFingerprint.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	if m[1] == "null" {
		return ""
	}
	return m[2]
}

var (
	// pollReOffsite matches the offsiteRedirect / url pair of an action.
	pollReOffsite = regexp.MustCompile(`"offsiteRedirect"\s*:\s*"([^"]+)"\s*,\s*"url"\s*:\s*"([^"]+)"`)
	// pollReActionURL matches any url field inside an action object.
	pollReActionURL = regexp.MustCompile(`(?s)"action"\s*:\s*\{[^{}]*"url"\s*:\s*"(https?://[^"]+)"`)
)

// submitPaymentFlexID extracts the payment-flexibility term id from a submit
// body.
//
// Port of ex_payment_flex_id (shp.py 2689-2718): the entity-encoded checkout
// HTML first, then the plain JSON form, then the parsed seller proposal.
func submitPaymentFlexID(body string) string {
	if v := submitBetween(body, "paymentFlexibilityTermsId&quot;:&quot;", "&quot;"); v != "" {
		return v
	}
	if v := submitBetween(body, `"paymentFlexibilityTermsId":"`, `"`); v != "" {
		return v
	}
	d := geoJSONDecode(body)
	if d == nil {
		return ""
	}
	for _, sp := range geoSellerProposals(d) {
		if sp == nil {
			continue
		}
		tmpl := geoNavMap(sp, "payment", "paymentFlexibilityPaymentTermsTemplate")
		if tmpl == nil {
			continue
		}
		if id := geoNavString(tmpl, "id"); id != "" {
			return id
		}
		if name := geoNavString(tmpl, "translatedName"); name != "" {
			return name
		}
	}
	return ""
}

// pollReceiptID extracts the receipt id from a response body.
//
// Port of ex_receipt_id (shp.py 2518-2562):
//
//  1. JSON navigation (data.submitForCompletion.receipt.id)
//  2. the named receipt types, any id format
//  3. any *Receipt GID
//  4. an explicit receiptId key
func pollReceiptID(body string) string {
	// 1. JSON navigation - immune to truncation and to any id format.
	if d := geoJSONDecode(body); d != nil {
		if id := geoNavString(d, "data", "submitForCompletion", "receipt", "id"); id != "" && strings.Contains(id, "Receipt") {
			return id
		}
	}
	// 2. named receipt types, any id format.
	if m := pollReNamedReceipt.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	// 3. any *Receipt GID.
	if m := pollReAnyReceipt.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	// 4. explicit receiptId key.
	if m := pollReReceiptIDKey.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

// submitPaymentMethodSkip lists the payment methods that are never a direct
// card vault. Port of the skip set of ex_seller_pmi (shp.py 2663-2670).
var submitPaymentMethodSkip = map[string]bool{
	"ApplePayWalletConfig":              true,
	"GooglePayWalletConfig":             true,
	"PaypalWalletConfig":                true,
	"AnyGiftCardPaymentMethod":          true,
	"AnyStripeSharedTokenPaymentMethod": true,
	"OffsiteProvider":                   true,
}

var (
	// pollReNamedReceipt matches the id of a named receipt type.
	pollReNamedReceipt = regexp.MustCompile(`"id"\s*:\s*"(gid://shopify/(?:Processing|Processed|Failed|ActionRequired|Successful)Receipt/[^"]+)"`)
	// pollReAnyReceipt matches the id of any receipt type.
	pollReAnyReceipt = regexp.MustCompile(`"id"\s*:\s*"(gid://shopify/[A-Za-z]*Receipt/[^"]+)"`)
	// pollReReceiptIDKey matches an explicit receiptId key.
	pollReReceiptIDKey = regexp.MustCompile(`"receiptId"\s*:\s*"([^"]+)"`)
)

// submitSellerPaymentIdentifier extracts the payment method identifier from the
// seller proposal of a submit body.
//
// Port of ex_seller_pmi (shp.py 2640-2687): two-pass selection - a
// supportsVaulting:true method wins (Shopify Payments, Stripe, Braintree),
// otherwise the first non-skipped method is used (e.g. GlobalE after a
// currency switch).
func submitSellerPaymentIdentifier(body string) string {
	d := geoJSONDecode(body)
	if d == nil {
		return ""
	}
	var sp map[string]interface{}
	for _, cand := range geoSellerProposals(d) {
		if cand != nil {
			sp = cand
			break
		}
	}
	if sp == nil {
		return ""
	}
	vaultable := ""
	fallback := ""
	for _, line := range geoNavSlice(sp, "payment", "availablePaymentLines") {
		pm := geoNavMap(line, "paymentMethod")
		if pm == nil {
			continue
		}
		if submitPaymentMethodSkip[geoNavString(pm, "__typename")] {
			continue
		}
		pmi := geoNavString(pm, "paymentMethodIdentifier")
		if pmi == "" {
			continue
		}
		if vault, ok := pm["supportsVaulting"].(bool); ok && vault && vaultable == "" {
			vaultable = pmi
		}
		if fallback == "" {
			fallback = pmi
		}
	}
	if vaultable != "" {
		return vaultable
	}
	return fallback
}

// pollReDelay matches the pollDelay hint of a receipt.
var pollReDelay = regexp.MustCompile(`"pollDelay"\s*:\s*"?(\d+)`)

// pollMaxDelay caps the honoured pollDelay hint so a bogus value cannot
// stall the attempt budget.
const pollMaxDelay = 5 * time.Second

// pollMinDelay floors the honoured pollDelay hint so a missing / nonsensical
// hint cannot turn the poll loop into a burst of back-to-back requests.
const pollMinDelay = 250 * time.Millisecond

// pollDelay returns how long to wait before the next poll.
//
// The hint is a number of MILLISECONDS - the same field and the same unit as
// the PendingTerms hint of the submit stage (see submitPendingPollDelay and
// the live capture documented on ex_pending_poll_delay, shp.py 2906-2925:
// Shopify sends "pollDelay": 500 for a 500ms wait). It was read as seconds
// here, so every ProcessingReceipt hint (the poll fragment always asks for
// one) turned into a 5s wait after the cap: eight polls then needed ~40s of
// pure sleeping inside the 60s wall-clock guard, which expired while the
// receipt was still processing and abandoned resolvable orders.
//
// An absent hint keeps the default inter-poll delay; an implausible hint is
// clamped into [pollMinDelay, pollMaxDelay].
func pollDelay(body string) time.Duration {
	m := pollReDelay.FindStringSubmatch(body)
	if m == nil {
		return pollRetryDelay
	}
	ms, err := strconv.Atoi(m[1])
	if err != nil || ms <= 0 {
		return pollRetryDelay
	}
	d := time.Duration(ms) * time.Millisecond
	if d < pollMinDelay {
		d = pollMinDelay
	}
	if d > pollMaxDelay {
		d = pollMaxDelay
	}
	return d
}

// submitRePollDelay matches the pollDelay hint of a PendingTerms block.
var submitRePollDelay = regexp.MustCompile(`"pollDelay"\s*:\s*(\d+)`)

// submitPendingPollDelay extracts the pollDelay (ms) hint from a PendingTerms
// block, in seconds.
//
// Port of ex_pending_poll_delay (shp.py 2906-2925). Capped at 2s so a huge
// hint cannot stall the attempt budget.
func submitPendingPollDelay(body string) time.Duration {
	m := submitRePollDelay.FindStringSubmatch(body)
	if m == nil {
		return 500 * time.Millisecond
	}
	ms, err := strconv.Atoi(m[1])
	if err != nil {
		return 500 * time.Millisecond
	}
	d := time.Duration(ms) * time.Millisecond
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	return d
}

// submitReDeliveryHandle matches a complete delivery strategy handle.
var submitReDeliveryHandle = regexp.MustCompile(`"selectedDeliveryStrategy"\s*:\s*\{"handle"\s*:\s*"([^"]+)"\s*,\s*"__typename"\s*:\s*"CompleteDeliveryStrategy"`)

// pollReceiptAmounts reads the order total and the currency out of a receipt
// body. The values are left untouched when the receipt carries none.
func pollReceiptAmounts(body string, totalPrice, currency string) (string, string) {
	r := pollReceiptMap(body)
	if r == nil {
		return totalPrice, currency
	}
	tp := geoNavMap(r, "purchaseOrder", "totalAmountToPay")
	if tp == nil {
		return totalPrice, currency
	}
	if a := geoNavString(tp, "amount"); a != "" {
		totalPrice = a
	}
	if c := geoNavString(tp, "currencyCode"); c != "" {
		currency = c
	}
	return totalPrice, currency
}

// submitReDeliveryHandle2 matches a bare uuid shaped handle.
var submitReDeliveryHandle2 = regexp.MustCompile(`"handle"\s*:\s*"([a-f0-9]{32}-[a-f0-9]{32})"`)

// submitDeliveryHandle extracts the delivery strategy handle from a body.
// Port of ex_delivery_handle (shp.py 2630-2635).
func submitDeliveryHandle(body string) string {
	if m := submitReDeliveryHandle.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	if m := submitReDeliveryHandle2.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

// submitSellerTotal extracts the seller proposal's checkout total from a body.
//
// Port of ex_total (shp.py 2927-2963): only true checkout totals are used,
// the buyer proposal's merchandise-only running total is deliberately not.
func submitSellerTotal(body string) string {
	d := geoJSONDecode(body)
	if d == nil {
		return ""
	}
	for _, sp := range geoSellerProposals(d) {
		if sp == nil {
			continue
		}
		for _, key := range []string{"checkoutTotal", "runningTotal", "totalPrice", "subtotalPrice", "total"} {
			v := geoNavString(sp, key, "value", "amount")
			if v == "" {
				continue
			}
			if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
				return v
			}
		}
	}
	return ""
}

// pollClassify3DS classifies the answer of an offsite challenge fetch.
//
// Port of _attempt_3ds_bypass (shp.py 3311-3342):
//
//	2xx + no challenge form -> FRICTIONLESS_OK (the ACS answered)
//	2xx + challenge form    -> CHALLENGE_HTML  (a real OTP is needed)
//	3xx                    -> CHALLENGE_HTML  (issuer redirect / enrolment)
//	anything else          -> FRICTIONLESS_FAIL
func pollClassify3DS(status int, contentType, body string) string {
	lower := strings.ToLower(body)
	ctype := strings.ToLower(contentType)
	isHTML := strings.Contains(ctype, "text/html") ||
		strings.Contains(lower, "<html") ||
		strings.Contains(lower, "<!doctype html")
	isChallenge := strings.Contains(body, `name="challengeForm"`) ||
		strings.Contains(body, `id="challengeData"`) ||
		strings.Contains(lower, "3ds-form") ||
		strings.Contains(lower, "otp") ||
		(strings.Contains(lower, "verification") && strings.Contains(lower, "form"))

	switch {
	case status >= 200 && status < 300:
		if isHTML && isChallenge {
			return poll3DSChallengeHTML
		}
		return poll3DSFrictionlessOK
	case status >= 300 && status < 400:
		return poll3DSChallengeHTML
	}
	return poll3DSFrictionlessFail
}

// submitReCombinedTaxAmount matches the combined tax+duty amount of an
// unparseable body.
var submitReCombinedTaxAmount = regexp.MustCompile(`"totalTaxAndDutyAmount"\s*:\s*\{[^}]*"amount"\s*:\s*"([0-9.]+)"`)

// submitReTaxAmount matches the pure tax amount of an unparseable body.
var submitReTaxAmount = regexp.MustCompile(`"totalTaxAmount"\s*:\s*\{[^}]*"amount"\s*:\s*"([0-9.]+)"`)

// submitSellerTaxAmount extracts the seller proposal's tax total from a body.
//
// Port of ex_tax_amount (shp.py 2806-2861). Shopify splits the proposed tax
// term into tax.totalTaxAmount (pure VAT/GST/sales tax), duty.totalDutyAmount
// and duty.totalAdditionalFees; proposedTotalAmount has to echo
// totalTaxAndDutyAmount, which is the sum of all three and is always present
// on the tax or the duty block. On domestic/US stores duty is 0 so
// totalTaxAmount happens to be correct; on international / GlobalE stores it
// is short by the duty, and the seller answers with
// PAYMENTS_UNACCEPTABLE_PAYMENT_AMOUNT - a negotiation signal that was being
// reported as a payment failure.
//
// Empty means "no usable amount": a PendingTerms block must not overwrite the
// last known tax amount, the caller keeps its previous value.
func submitSellerTaxAmount(body string) string {
	d := geoJSONDecode(body)
	if d == nil {
		return ""
	}
	for _, sp := range geoSellerProposals(d) {
		if sp == nil {
			continue
		}
		// A PendingTerms block means the seller is still computing the tax
		// (and/or the duty) for this address: any combined amount read now
		// would be partial, so keep the caller's last known value.
		tax := geoNavMap(sp, "tax")
		duty := geoNavMap(sp, "duty")
		if geoNavString(tax, "__typename") == "PendingTerms" ||
			geoNavString(duty, "__typename") == "PendingTerms" {
			return ""
		}
		// The combined amount lives on the tax block or, when duty is billed
		// separately, on the duty block.
		if v := geoNavString(tax, "totalTaxAndDutyAmount", "value", "amount"); v != "" {
			return v
		}
		if v := geoNavString(duty, "totalTaxAndDutyAmount", "value", "amount"); v != "" {
			return v
		}
		// Fallback: pure tax amount (stores without a duty block).
		if v := geoNavString(tax, "totalTaxAmount", "value", "amount"); v != "" {
			return v
		}
	}
	// Regex fallback for bodies that could not be parsed - combined first.
	for _, pat := range []*regexp.Regexp{submitReCombinedTaxAmount, submitReTaxAmount} {
		if m := pat.FindStringSubmatch(body); m != nil {
			return m[1]
		}
	}
	return ""
}

// submitRetryDelay is the short wait before a rejected submit is retried.
const submitRetryDelay = 1 * time.Second

// submitMaxThrottleDelay caps the honoured pollAfter hint of a throttled
// submit, so a bogus value cannot stall the attempt budget.
const submitMaxThrottleDelay = 5 * time.Second

// submitThrottleDelay returns how long to wait before retrying a throttled
// submit.
//
// The pollAfter hint is honoured but capped. The hint is a number of seconds;
// a value that is clearly milliseconds is converted.
func submitThrottleDelay(result map[string]interface{}) time.Duration {
	if result == nil {
		return submitRetryDelay
	}
	v, ok := result["pollAfter"]
	if !ok {
		return submitRetryDelay
	}
	var secs float64
	switch n := v.(type) {
	case float64:
		secs = n
	case int:
		secs = float64(n)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return submitRetryDelay
		}
		secs = f
	default:
		return submitRetryDelay
	}
	if secs <= 0 {
		return submitRetryDelay
	}
	if secs > 100 {
		// The hint is in milliseconds.
		secs = secs / 1000
	}
	d := time.Duration(secs * float64(time.Second))
	if d > submitMaxThrottleDelay {
		d = submitMaxThrottleDelay
	}
	return d
}

// submitResultHasReceipt reports whether a submitForCompletion payload carries
// a receipt, i.e. the payment was accepted.
func submitResultHasReceipt(result map[string]interface{}) bool {
	if result == nil {
		return false
	}
	switch geoNavString(result, "__typename") {
	case "SubmitSuccess", "SubmitAlreadyAccepted", "SubmittedForCompletion", "SubmitSuccessWithReceipt":
		return true
	}
	return false
}

// submitBetween returns the text between the first occurrence of start and
// the following occurrence of end. Empty when either marker is missing.
func submitBetween(text, start, end string) string {
	idx := strings.Index(text, start)
	if idx == -1 {
		return ""
	}
	rest := text[idx+len(start):]
	idx2 := strings.Index(rest, end)
	if idx2 == -1 {
		return ""
	}
	return rest[:idx2]
}
