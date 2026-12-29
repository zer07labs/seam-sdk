package crypto

// The contexts of a decision and the rights stamp among them. Vectors: conformance/v8/stamp-vectors.json.
//
// A document sent with a decision is sealed by name only. Whoever holds the document can compare: the answer
// says whether the decision names exactly these bytes, never whether the stamp is good.

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

// RightsStampDocType is the doc_type of a rights stamp.
const RightsStampDocType = "loop.rights_stamp.v1"

// StampState says what a decision and a rights stamp have to do with each other (CompareStamp).
type StampState string

const (
	StampSealedHere    StampState = "sealed_here"    // the decision names exactly these bytes
	StampNotInRecord   StampState = "not_in_record"  // it names its contexts, and this stamp is not one of them
	StampNotShown      StampState = "not_shown"      // it has contexts, and no stamp was given
	StampNone          StampState = "none"           // it has no context, so no stamp
	StampLookElsewhere StampState = "look_elsewhere" // this form does not list them; the seal event covers them
)

// ContextName is the name (ctx_ref) a decision seals for a document whose bytes came with the request.
func ContextName(document []byte) string {
	text := []byte(`{"content":[`)
	for i, b := range document {
		if i > 0 {
			text = append(text, ',')
		}
		text = strconv.AppendUint(text, uint64(b), 10)
	}
	hash := sha256.Sum256(append(text, `]}`...))
	return "sha256:" + hex.EncodeToString(hash[:])
}

// protoFields gives the text and byte fields of one protobuf message, the last of each. Every other field is
// passed over.
func protoFields(b []byte, texts, others []protowire.Number) (map[protowire.Number][]byte, bool) {
	out := map[protowire.Number][]byte{}
	for len(b) > 0 {
		num, wire, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, false
		}
		b = b[n:]
		size := protowire.ConsumeFieldValue(num, wire, b)
		if size < 0 {
			return nil, false
		}
		if text := slices.Contains(texts, num); text || slices.Contains(others, num) {
			if wire != protowire.BytesType {
				return nil, false
			}
			value, _ := protowire.ConsumeBytes(b)
			if text && !utf8.Valid(value) {
				return nil, false
			}
			if num == 4 {
				if _, ok := protoFields(value, []protowire.Number{1}, []protowire.Number{2}); !ok {
					return nil, false
				}
			}
			out[num] = value
		}
		b = b[size:]
	}
	return out, true
}

// CompareStamp compares the names a decision seals (CommitmentProofReport.Contexts) with a rights stamp, given
// as the exact bytes that were sent. Nil contexts are "this form does not list them", an empty list is "none";
// a nil stamp is "none to compare". No answer changes whether the decision is verified, and none says that the
// stamp gives the right. Bytes that are no rights stamp are refused (not_a_stamp).
func CompareStamp(contexts []string, stamp []byte) (StampState, error) {
	if stamp != nil {
		// SignedDocument: 1 signed_bytes, 2 doc_type, 3 digest, 4 signatures {1 key_id, 2 signature}.
		document, ok := protoFields(stamp, []protowire.Number{2, 3}, []protowire.Number{1, 4})
		if !ok || string(document[2]) != RightsStampDocType {
			return "", refuse("not_a_stamp")
		}
	}
	switch {
	case contexts == nil:
		return StampLookElsewhere, nil
	case stamp != nil && slices.Contains(contexts, ContextName(stamp)):
		return StampSealedHere, nil
	case stamp != nil:
		return StampNotInRecord, nil
	case len(contexts) > 0:
		return StampNotShown, nil
	}
	return StampNone, nil
}
