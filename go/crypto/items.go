package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	itemsHashDomain     = "seam-items:v1"
	requesterHashDomain = "seam-requester:v1"
	partProofDomain     = "seam.part.v1"

	itemsMaxBytes = 4096
	itemsMaxCount = 16
	heldPartBytes = 79
	// A stored part is at least its nonce, its tag, and two bytes.
	storedPartMinBytes = 42

	// criticalItemType is the first type a reader must know or refuse.
	criticalItemType = 0x8000
	// ItemTypeHeld is the one critical type this reader knows: a part held outside the record.
	ItemTypeHeld = 0x8001
)

// ItemKind is what the type of an item says about its value.
type ItemKind string

const (
	ItemHeld        ItemKind = "held"           // a part held outside the record (Item.Held)
	ItemReference   ItemKind = "reference"      // an object in another system (Item.System, ID, Hash)
	ItemDecision    ItemKind = "decision"       // another decision (Item.Relation, ID, Hash)
	ItemAmount      ItemKind = "decided_amount" // what the caller stated the amount to be (Item.DecidedAmount)
	ItemMustRefuse  ItemKind = "must_refuse"    // a critical type this reader does not know
	ItemCustomerBox ItemKind = "customer_box"   // a customer's own bytes, not read
	ItemUnknown     ItemKind = "unknown"        // a later type that is safe to pass over
)

// HeldPart is one part of a message that is stored beside the record: its place, its lengths, the proof of its
// plain bytes (CheckPartProof) and the SHA-256 of its stored bytes.
type HeldPart struct {
	Role          uint8
	Media         uint16
	MessageNumber uint32
	PlainLength   uint32
	StoredLength  uint32
	Proof         [32]byte
	StoredHash    [32]byte
}

// Item is one item of a sealed record. Value is always its exact bytes; Kind says which other members are set.
type Item struct {
	Type          uint16
	Kind          ItemKind
	Held          *HeldPart
	System        string
	Relation      uint8
	ID            string
	Hash          []byte // nil when the item states none
	DecidedAmount *DecidedAmount
	Value         []byte
}

// Amount is Number / 10^Decimals of Unit. A direction is part of the action, so Number is never negative.
// String writes it with all its decimals (1250.00 EUR).
type Amount struct {
	Number   uint64
	Decimals uint8
	Unit     string
}

// Money reports whether the unit is a currency (three capitals).
func (a Amount) Money() bool { return currencyForm.MatchString(a.Unit) }

func (a Amount) String() string {
	digits := fmt.Sprintf("%0*d", int(a.Decimals)+1, a.Number)
	if cut := len(digits) - int(a.Decimals); a.Decimals > 0 {
		digits = digits[:cut] + "." + digits[cut:]
	}
	return digits + " " + a.Unit
}

// DecidedAmount is what the caller stated the amount of the decision to be. Action says what the amount is of;
// it is not compared with the action of the record. Amount is nil for "no amount", which is not 0.
type DecidedAmount struct {
	Action string
	Amount *Amount
}

var (
	currencyForm = regexp.MustCompile(`^[A-Z]{3}$`)
	unitForm     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// currencies are the decimals of each currency (ISO 4217 list one, published 2026-09-17). The table only grows,
// and the decimals of a code never change.
var currencies = func() map[string]uint8 {
	out := map[string]uint8{}
	for decimals, codes := range map[uint8]string{
		0: "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF",
		2: "AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE " +
			"CHF CHW CNY COP COU CRC CUP CVE CZK DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GTQ GYD " +
			"HKD HNL HTG HUF IDR ILS INR IRR JMD KES KGS KHR KPW KYD KZT LAK LBP LKR LRD LSL MAD MDL MGA MKD MMK " +
			"MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD PAB PEN PGK PHP PKR PLN QAR RON RSD " +
			"RUB SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TOP TRY TTD TWD TZS UAH " +
			"USD USN UYU UZS VED VES WST XAD XCD XCG YER ZAR ZMW ZWG",
		3: "BHD IQD JOD KWD LYD OMR TND",
		4: "CLF UYW",
	} {
		for _, code := range strings.Fields(codes) {
			out[code] = decimals
		}
	}
	return out
}()

// CurrencyDecimals gives the decimals of a currency; false for a code that is not in this SDK's table.
func CurrencyDecimals(code string) (uint8, bool) {
	d, ok := currencies[code]
	return d, ok
}

// ItemsBody is a decoded items body. CriticalTypes are the types from 0x8000 on, each once and rising. Hash is
// slot 13 of `seam-commitment-digest:v8`.
type ItemsBody struct {
	Items         []Item
	CriticalTypes []uint32
	Hash          [32]byte
}

// RefuseUnknown refuses (unknown_item) a body with a critical type this reader does not know. DecodeItems does
// not: such a body is well formed, but no answer may be read from its record.
func (b ItemsBody) RefuseUnknown() error { return refuseUnknownItem(b.CriticalTypes) }

func refuseUnknownItem(criticalTypes []uint32) error {
	for _, t := range criticalTypes {
		if t != ItemTypeHeld {
			return refuse("unknown_item")
		}
	}
	return nil
}

// DecidedAmount is the decided amount, nil when the record states none.
func (b ItemsBody) DecidedAmount() *DecidedAmount {
	for _, it := range b.Items {
		if it.DecidedAmount != nil {
			return it.DecidedAmount
		}
	}
	return nil
}

// ItemsHash is SHA-256( F("seam-items:v1") ‖ body ). A record without items has the hash of no bytes.
func ItemsHash(body []byte) [32]byte { return domainHash(itemsHashDomain, body) }

// RequesterHash is SHA-256( F("seam-requester:v1") ‖ body ). A record without a requester has the hash of no
// bytes.
func RequesterHash(body []byte) [32]byte { return domainHash(requesterHashDomain, body) }

func domainHash(domain string, body []byte) [32]byte {
	return sha256.Sum256(append(be64Frame(nil, []byte(domain)), body...))
}

func (r *byteReader) be16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

// shortText is `u8 length ‖ UTF-8`, not empty.
func (r *byteReader) shortText() (string, error) {
	n, err := r.u8()
	if err != nil {
		return "", err
	}
	b, err := r.take(uint64(n))
	if err != nil {
		return "", err
	}
	if n == 0 || !utf8.Valid(b) {
		return "", refuse(r.truncated)
	}
	return string(b), nil
}

// optionalHash is `0x00`, or `0x01 ‖ 32 bytes`.
func (r *byteReader) optionalHash() ([]byte, error) {
	marker, err := r.u8()
	if err != nil || marker == 0 {
		return nil, err
	}
	if marker != 1 {
		return nil, refuse(r.truncated)
	}
	b, err := r.take(32)
	return bytes.Clone(b), err
}

// DecodeItems is the strict decoder of an items body. It refuses with items_too_long, items_truncated,
// items_version, items_count, item_value, items_order, items_trailing, amount_twice (at most one item is a
// decided amount) or amount_currency_unknown. The last says nothing against the record: its currency may be
// younger than this SDK. Show it as "not verified", never as forged.
func DecodeItems(body []byte) (ItemsBody, error) {
	var none ItemsBody
	if len(body) > itemsMaxBytes {
		return none, refuse("items_too_long")
	}
	r := &byteReader{b: body, truncated: "items_truncated"}
	version, err := r.u8()
	if err != nil {
		return none, err
	}
	if version != 1 {
		return none, refuse("items_version")
	}
	if _, err := r.take(32); err != nil { // the salt
		return none, err
	}
	count, err := r.u8()
	if err != nil {
		return none, err
	}
	if count < 1 || count > itemsMaxCount {
		return none, refuse("items_count")
	}
	out := ItemsBody{Hash: ItemsHash(body)}
	var before []byte
	for range count {
		typ, err := r.be16()
		if err != nil {
			return none, err
		}
		n, err := r.be16()
		if err != nil {
			return none, err
		}
		value, err := r.take(uint64(n))
		if err != nil {
			return none, err
		}
		item, err := decodeItem(typ, value)
		if err != nil {
			return none, err
		}
		key := append(binary.BigEndian.AppendUint16(nil, typ), value...)
		if before != nil && bytes.Compare(before, key) >= 0 {
			return none, refuse("items_order")
		}
		before = key
		out.Items = append(out.Items, item)
		if t := uint32(typ); t >= criticalItemType && !slices.Contains(out.CriticalTypes, t) {
			out.CriticalTypes = append(out.CriticalTypes, t)
		}
	}
	if err := r.done("items_trailing"); err != nil {
		return none, err
	}
	amounts := 0
	for _, it := range out.Items {
		if it.DecidedAmount != nil {
			amounts++
		}
	}
	if amounts > 1 {
		return none, refuse("amount_twice")
	}
	// Last, so that it is only said of a body without any other fault.
	if d := out.DecidedAmount(); d != nil && d.Amount != nil && d.Amount.Money() {
		if _, ok := CurrencyDecimals(d.Amount.Unit); !ok {
			return none, refuse("amount_currency_unknown")
		}
	}
	return out, nil
}

// decodeItem reads one value. Whatever is wrong inside it is item_value.
func decodeItem(typ uint16, value []byte) (Item, error) {
	it := Item{Type: typ, Value: bytes.Clone(value)}
	r := &byteReader{b: value, truncated: "item_value"}
	var err error
	switch {
	case typ == ItemTypeHeld:
		it.Kind = ItemHeld
		it.Held, err = decodeHeldPart(value)
		return it, err
	case typ == 1:
		it.Kind = ItemReference
		if it.System, err = r.shortText(); err != nil {
			return it, err
		}
	case typ == 2:
		it.Kind = ItemDecision
		if it.Relation, err = r.u8(); err != nil {
			return it, err
		}
		if it.Relation == 0 {
			return it, refuse("item_value")
		}
	case typ == 3:
		it.Kind = ItemAmount
		if it.DecidedAmount, err = r.decidedAmount(); err != nil {
			return it, err
		}
		return it, r.done("item_value")
	case typ >= criticalItemType:
		it.Kind = ItemMustRefuse
		return it, nil
	case typ>>12 == 4:
		it.Kind = ItemCustomerBox
		return it, nil
	default:
		it.Kind = ItemUnknown
		return it, nil
	}
	if it.ID, err = r.shortText(); err != nil {
		return it, err
	}
	if it.Hash, err = r.optionalHash(); err != nil {
		return it, err
	}
	return it, r.done("item_value")
}

func (r *byteReader) decidedAmount() (*DecidedAmount, error) {
	action, err := r.shortText()
	if err != nil {
		return nil, err
	}
	out := &DecidedAmount{Action: action}
	present, err := r.u8()
	if err != nil || present == 0 {
		return out, err
	}
	if present != 1 {
		return nil, refuse("item_value")
	}
	a := &Amount{}
	if a.Number, err = r.be64(); err != nil {
		return nil, err
	}
	if a.Decimals, err = r.u8(); err != nil {
		return nil, err
	}
	if a.Unit, err = r.shortText(); err != nil {
		return nil, err
	}
	// One form of each value. A currency that is not in the table is refused last, by DecodeItems.
	var good bool
	if a.Money() {
		decimals, known := CurrencyDecimals(a.Unit)
		good = !known || decimals == a.Decimals
	} else {
		good = unitForm.MatchString(a.Unit) && (a.Decimals == 0 || a.Number%10 > 0)
	}
	if !good || a.Number > math.MaxInt64 || a.Decimals > 18 {
		return nil, refuse("item_value")
	}
	out.Amount = a
	return out, nil
}

func decodeHeldPart(v []byte) (*HeldPart, error) {
	if len(v) != heldPartBytes {
		return nil, refuse("item_value")
	}
	h := &HeldPart{
		Role: v[0], Media: binary.BigEndian.Uint16(v[1:]), MessageNumber: binary.BigEndian.Uint32(v[3:]),
		PlainLength: binary.BigEndian.Uint32(v[7:]), StoredLength: binary.BigEndian.Uint32(v[11:]),
		Proof: [32]byte(v[15:47]), StoredHash: [32]byte(v[47:]),
	}
	if h.Role == 0 || h.Media == 0 || h.PlainLength == 0 || h.StoredLength < storedPartMinBytes {
		return nil, refuse("item_value")
	}
	return h, nil
}

// PartSecret is the key and the salt of one held part. Position is the item's place in ItemsBody.Items.
type PartSecret struct {
	Position uint8
	Key      [32]byte
	Salt     [32]byte
}

// DecodeSecrets is the strict decoder of the secrets body that belongs to items: one secret for each held item,
// in order. It refuses with secrets_truncated, secrets_version, secrets_count, secrets_trailing or
// secrets_positions.
func DecodeSecrets(body []byte, items ItemsBody) ([]PartSecret, error) {
	r := &byteReader{b: body, truncated: "secrets_truncated"}
	version, err := r.u8()
	if err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, refuse("secrets_version")
	}
	count, err := r.u8()
	if err != nil {
		return nil, err
	}
	if count < 1 || count > itemsMaxCount {
		return nil, refuse("secrets_count")
	}
	var out []PartSecret
	var positions, held []int
	for range count {
		b, err := r.take(65)
		if err != nil {
			return nil, err
		}
		out = append(out, PartSecret{Position: b[0], Key: [32]byte(b[1:33]), Salt: [32]byte(b[33:])})
		positions = append(positions, int(b[0]))
	}
	if err := r.done("secrets_trailing"); err != nil {
		return nil, err
	}
	for i, it := range items.Items {
		if it.Type == ItemTypeHeld {
			held = append(held, i)
		}
	}
	if !slices.Equal(positions, held) {
		return nil, refuse("secrets_positions")
	}
	return out, nil
}

// RequesterBody is a decoded requester body: on whose behalf the decision was asked for. Hash is slot 15 of
// `seam-commitment-digest:v8`.
type RequesterBody struct {
	Kind uint8
	ID   string
	Hash [32]byte
}

// DecodeRequester is the strict decoder of a requester body. It refuses with requester_version or
// requester_value.
func DecodeRequester(body []byte) (RequesterBody, error) {
	var none RequesterBody
	r := &byteReader{b: body, truncated: "requester_value"}
	version, err := r.u8()
	if err != nil {
		return none, err
	}
	if version != 1 {
		return none, refuse("requester_version")
	}
	if _, err := r.take(32); err != nil { // the salt
		return none, err
	}
	kind, err := r.u8()
	if err != nil {
		return none, err
	}
	id := r.b[r.p:]
	if kind == 0 || len(id) == 0 || !utf8.Valid(id) {
		return none, refuse("requester_value")
	}
	return RequesterBody{Kind: kind, ID: string(id), Hash: RequesterHash(body)}, nil
}

// partPlainMax is the most plain bytes a held part is made over (the runtime's PART_PLAIN_MAX); a part has at
// least one.
const partPlainMax = 16_777_216

// PartProof is the proof of a held part's plain bytes under its salt:
// HMAC-SHA256(salt, "seam.part.v1" ‖ u8 role ‖ be16 media ‖ be32 length ‖ plain).
// Plain of 0 bytes or of more than 16,777,216 has no proof and refuses as part_plain_limit: its length is
// never truncated into the be32.
func PartProof(salt [32]byte, role uint8, media uint16, plain []byte) ([32]byte, error) {
	if len(plain) < 1 || len(plain) > partPlainMax {
		return [32]byte{}, refuse("part_plain_limit")
	}
	head := append([]byte(partProofDomain), role)
	head = binary.BigEndian.AppendUint16(head, media)
	head = binary.BigEndian.AppendUint32(head, uint32(len(plain)))
	mac := hmac.New(sha256.New, salt[:])
	mac.Write(head)
	mac.Write(plain)
	return [32]byte(mac.Sum(nil)), nil
}

// CheckPartProof reports, in constant time, whether plain is the content the held item was sealed with: its
// length is the item's PlainLength and its PartProof under salt is the item's Proof. Plain outside PartProof's
// bounds answers false. The salt is 32 bytes by its type. The part only: true says nothing of the record that
// holds it (VerifyTCT, VerifyCommitmentProof).
func CheckPartProof(h HeldPart, salt [32]byte, plain []byte) bool {
	if uint64(len(plain)) != uint64(h.PlainLength) {
		return false
	}
	want, err := PartProof(salt, h.Role, h.Media, plain)
	if err != nil {
		return false
	}
	return hmac.Equal(h.Proof[:], want[:])
}

// CommitmentItems is `items` of a v8 commitment as it is served: the hash of the items body, its critical types,
// and the body itself unless the reader may not see it (nil Raw).
type CommitmentItems struct {
	Digest        []byte
	CriticalTypes []uint32
	Raw           []byte
}

// CommitmentRequester is `requester` of a v8 commitment as it is served: the hash of the requester body, and the
// body itself unless the reader may not see it (nil Raw).
type CommitmentRequester struct {
	Digest []byte
	Raw    []byte
}

// ContentState says how much of a record's content a reader has. A state this SDK does not know is not
// ContentComplete.
type ContentState string

const (
	ContentErased          ContentState = "erased"
	ContentUnknownItem     ContentState = "unknown_item"
	ContentNotShown        ContentState = "not_shown"
	ContentMissing         ContentState = "missing"
	ContentNotAvailableNow ContentState = "not_available_now"
	ContentComplete        ContentState = "complete"
)

// Complete reports whether the reader has all of the content. Only then is a verified record an answer.
func (s ContentState) Complete() bool { return s == ContentComplete }

// contentState is the state of a commitment that verified. A held part is never in the commitment itself.
func contentState(items *CommitmentItems) ContentState {
	if items != nil && (items.Raw == nil || slices.Contains(items.CriticalTypes, ItemTypeHeld)) {
		return ContentNotShown
	}
	return ContentComplete
}

// checkCriticalTypes: from 0x8000 to 0xffff, each once, rising.
func checkCriticalTypes(types []uint32) error {
	for i, t := range types {
		if t < criticalItemType || t > 0xffff || (i > 0 && types[i-1] >= t) {
			return refuse("critical_types_form")
		}
	}
	return nil
}

// checkBodyHash: slots 13 and 15 are always there, and always a hash.
func checkBodyHash(digest []byte, missing string) error {
	switch len(digest) {
	case sha256.Size:
		return nil
	case 0:
		return refuse(missing)
	}
	return refuse("digest_length")
}

// servedItems checks `items` against itself and gives slots 13 and 14.
func servedItems(items *CommitmentItems) (hash []byte, criticalTypes []uint32, err error) {
	none := ItemsHash(nil)
	if items == nil {
		return none[:], nil, nil
	}
	if err := checkBodyHash(items.Digest, "items_hash_missing"); err != nil {
		return nil, nil, err
	}
	if bytes.Equal(items.Digest, none[:]) {
		return nil, nil, refuse("public_empty_field")
	}
	if err := checkCriticalTypes(items.CriticalTypes); err != nil {
		return nil, nil, err
	}
	if items.Raw != nil {
		body, err := DecodeItems(items.Raw)
		if err != nil {
			return nil, nil, err
		}
		if !bytes.Equal(body.Hash[:], items.Digest) {
			return nil, nil, refuse("items_hash_mismatch")
		}
		if !slices.Equal(body.CriticalTypes, items.CriticalTypes) {
			return nil, nil, refuse("critical_types_mismatch")
		}
	}
	return items.Digest, items.CriticalTypes, nil
}

// servedRequester checks `requester` against itself and gives slot 15.
func servedRequester(requester *CommitmentRequester) ([]byte, error) {
	none := RequesterHash(nil)
	if requester == nil {
		return none[:], nil
	}
	if err := checkBodyHash(requester.Digest, "requester_hash_missing"); err != nil {
		return nil, err
	}
	if bytes.Equal(requester.Digest, none[:]) {
		return nil, refuse("public_empty_field")
	}
	if requester.Raw != nil {
		body, err := DecodeRequester(requester.Raw)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(body.Hash[:], requester.Digest) {
			return nil, refuse("requester_hash_mismatch")
		}
	}
	return requester.Digest, nil
}

// readCommitmentParts reads `items` and `requester` of a commitment in JSON. readBytes is the form its bytes
// have there: restBytes or bundleBytes. A member that is there must have its type, null included, else
// json_field; a member the page does not name is passed over.
func readCommitmentParts(root map[string]json.RawMessage, readBytes func(json.RawMessage) ([]byte, bool)) (*CommitmentItems, *CommitmentRequester, error) {
	bad := false
	member := func(obj map[string]json.RawMessage, name string, required bool) []byte {
		raw, ok := obj[name]
		if !ok {
			bad = bad || required
			return nil
		}
		b, ok := readBytes(raw)
		bad = bad || !ok
		return b
	}
	var items *CommitmentItems
	if raw, ok := root["items"]; ok {
		obj, ok := jsonObject(raw)
		types, okTypes := uintList(obj["critical_types"], 32)
		bad = bad || !ok || !okTypes
		items = &CommitmentItems{Digest: member(obj, "digest", true), CriticalTypes: types, Raw: member(obj, "raw", false)}
	}
	var requester *CommitmentRequester
	if raw, ok := root["requester"]; ok {
		obj, ok := jsonObject(raw)
		bad = bad || !ok
		requester = &CommitmentRequester{Digest: member(obj, "digest", true), Raw: member(obj, "raw", false)}
	}
	if bad {
		return nil, nil, refuse("json_field")
	}
	return items, requester, nil
}

// uintList is a JSON list of whole numbers of at most bits bits. Never nil when it is one.
func uintList(raw json.RawMessage, bits int) ([]uint32, bool) {
	var list []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &list) != nil {
		return nil, false
	}
	r := &proofReader{}
	out := make([]uint32, 0, len(list))
	for _, n := range list {
		out = append(out, uint32(r.uint(n, bits)))
	}
	return out, !r.bad
}

// restBytes are bytes as REST serves them: a list of whole numbers from 0 to 255.
func restBytes(raw json.RawMessage) ([]byte, bool) {
	list, ok := uintList(raw, 8)
	out := make([]byte, 0, len(list))
	for _, n := range list {
		out = append(out, byte(n))
	}
	return out, ok
}

// bundleBytes are bytes as an evidence bundle writes them: lowercase hex.
func bundleBytes(raw json.RawMessage) ([]byte, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	return b, err == nil && hex.EncodeToString(b) == s
}
