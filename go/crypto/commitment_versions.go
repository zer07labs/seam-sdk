package crypto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
)

// CommitmentDigestDomainV7 is the domain tag of `seam-commitment-digest:v7` (field 0).
// Normative: seam-runtime docs/specs/seam-commitment-digest.v7.md.
const CommitmentDigestDomainV7 = "seam-commitment-digest:v7"

// CommitmentDigestDomainV8 is the domain tag of `seam-commitment-digest:v8` (slot 0).
const CommitmentDigestDomainV8 = "seam-commitment-digest:v8"

// digestInputs is what one field encoder may read: the commitment, its resolved explanation digest (field 8),
// fields 9-15, and the domain of the version being hashed.
type digestInputs struct {
	domain      string
	c           Commitment
	explanation []byte
	f           CommitmentDigestFields
}

// fieldEncoder is the exact preimage of one field.
type fieldEncoder func(digestInputs) ([]byte, error)

// commitmentVersionRow is everything that differs between two commitment digest versions. The digest is
// SHA-256 over the encodings of fields, in order.
type commitmentVersionRow struct {
	version CommitmentVersion
	name    string
	domain  string
	// named is whether the TCT statement names the domain. v5's does not: its statement has two members.
	named bool
	// gateV2 is whether the record may carry the exact Gate body v2/v3, with the chain's env always beside it.
	// v7 requires the body; v8 also seals a record without one.
	gateV2 bool
	// parts is whether the record carries items and a requester.
	parts  bool
	fields []fieldEncoder
	// check refuses fields 9-15 values the version cannot carry, before anything is hashed.
	check func(CommitmentDigestFields) error
	// project reads a held commitment as this version reads it, giving the commitment to hash and its fields
	// 9-15. personReader is whether the caller also runs CheckPersonDecisionRecord on the record.
	project func(c Commitment, personReader bool) (Commitment, CommitmentDigestFields, error)
}

// commitmentVersions is the one table of commitment digest versions this SDK reads. CommitmentDigest, the
// statement selection and the readers all work from it: a further version is one more row.
var commitmentVersions = []commitmentVersionRow{
	{
		version: CommitmentV5, name: "v5", domain: CommitmentDigestDomain,
		fields: []fieldEncoder{
			encDomain, encID, encAction, encAuthority, encSupersedes, encAuthMethod, encTrustBasis,
			encCommitter, encExplanation, encSelection, encGate, encGoverningDoc,
		},
		check: checkV5Fields, project: projectV5,
	},
	{
		version: CommitmentV6, name: "v6", domain: CommitmentDigestDomainV6, named: true,
		fields: []fieldEncoder{
			encDomain, encID, encAction, encAuthority, encSupersedes, encAuthMethod, encTrustBasis,
			encCommitter, encExplanation, encSelection, encGate, encGoverningDoc, encEnv,
		},
		check: checkV6Fields, project: projectV6,
	},
	{
		version: CommitmentV7, name: "v7", domain: CommitmentDigestDomainV7, named: true, gateV2: true,
		fields: []fieldEncoder{
			encDomain, encID, encAction, encAuthority, encSupersedesV7, encAuthMethod, encTrustBasisV7,
			encCommitter, encExplanation, encSelection, encGate, encGoverningDoc, encEnv,
		},
		check: checkV7Fields, project: projectV7,
	},
	{
		version: CommitmentV8, name: "v8", domain: CommitmentDigestDomainV8, named: true, gateV2: true, parts: true,
		fields: []fieldEncoder{
			encDomain, encID, encAction, encAuthority, encSupersedesV7, encAuthMethod, encTrustBasisV7,
			encCommitter, encExplanation, encSelection, encGate, encGoverningDoc, encEnv,
			encItemsHash, encCriticalTypes, encRequesterHash,
		},
		check: checkV8Fields, project: projectV8,
	},
}

func commitmentRow(version CommitmentVersion) (commitmentVersionRow, bool) {
	for _, row := range commitmentVersions {
		if row.version == version {
			return row, true
		}
	}
	return commitmentVersionRow{}, false
}

// refuseNewer refuses what a later version added in a version that does not carry it.
func (row commitmentVersionRow) refuseNewer(c Commitment) error {
	if (c.Items != nil || c.Requester != nil) && !row.parts {
		return refuse("public_field_needs_v8")
	}
	if c.GateV2 != nil && !row.gateV2 {
		return refuse("gate_body_v2_outside_v7")
	}
	return nil
}

// namedCommitmentRow is the version whose statement names this domain.
func namedCommitmentRow(domain string) (commitmentVersionRow, bool) {
	for _, row := range commitmentVersions {
		if row.named && row.domain == domain {
			return row, true
		}
	}
	return commitmentVersionRow{}, false
}

func framedText(s string) ([]byte, error) { return be64Frame(nil, []byte(s)), nil }

func encDomain(in digestInputs) ([]byte, error)      { return framedText(in.domain) }
func encID(in digestInputs) ([]byte, error)          { return framedText(in.c.ID) }
func encAction(in digestInputs) ([]byte, error)      { return framedText(in.c.Action) }
func encAuthority(in digestInputs) ([]byte, error)   { return framedText(in.c.Authority) }
func encAuthMethod(in digestInputs) ([]byte, error)  { return framedText(in.c.AuthMethod) }
func encTrustBasis(in digestInputs) ([]byte, error)  { return framedText(in.c.TrustBasis) }
func encCommitter(in digestInputs) ([]byte, error)   { return framedText(in.c.Committer) }
func encExplanation(in digestInputs) ([]byte, error) { return be64Frame(nil, in.explanation), nil }
func encSelection(in digestInputs) ([]byte, error)   { return slotEncoding(in.f.SelectionDigest), nil }
func encGate(in digestInputs) ([]byte, error)        { return slotEncoding(in.f.GateDigest), nil }
func encGoverningDoc(in digestInputs) ([]byte, error) {
	return slotEncoding(in.f.GoverningDocSha256), nil
}
func encEnv(in digestInputs) ([]byte, error) { return envEncoding(in.f.Env), nil }

// Slots 13-15 have no absent form: a record without items or a requester has the hash of no bytes there.
func encItemsHash(in digestInputs) ([]byte, error) { return be64Frame(nil, in.f.ItemsHash), nil }
func encRequesterHash(in digestInputs) ([]byte, error) {
	return be64Frame(nil, in.f.RequesterHash), nil
}
func encCriticalTypes(in digestInputs) ([]byte, error) {
	var types []byte
	for _, t := range in.f.CriticalTypes {
		types = binary.BigEndian.AppendUint16(types, uint16(t))
	}
	return be64Frame(nil, types), nil
}
func encSupersedes(in digestInputs) ([]byte, error) {
	return optionalTextEncoding(in.c.Supersedes), nil
}

// supersedesDigestMarker separates the session from the digest in a sealed `supersedes`.
const supersedesDigestMarker = "/sha256:"

// encSupersedesV7 is field 4 under v7: `0x00` when absent, else `0x01 ‖ F(session) ‖ digest32`, read from
// "<session>/sha256:<64 lowercase hex>". It splits at the last marker, because a session id may hold one. A
// value of any other form is refused (v7_supersedes_not_binary), never framed as text.
func encSupersedesV7(in digestInputs) ([]byte, error) {
	if in.c.Supersedes == nil {
		return []byte{0x00}, nil
	}
	s := *in.c.Supersedes
	at := strings.LastIndex(s, supersedesDigestMarker)
	if at < 0 || !isLowerHex64(s[at+len(supersedesDigestMarker):]) {
		return nil, refuse("v7_supersedes_not_binary")
	}
	digest, err := hex.DecodeString(s[at+len(supersedesDigestMarker):])
	if err != nil {
		return nil, refuse("v7_supersedes_not_binary")
	}
	return append(be64Frame([]byte{0x01}, []byte(s[:at])), digest...), nil
}

// encTrustBasisV7 is field 6 under v7: `0x00 ‖ F(level)` when the trust basis is exactly
// "<committer>:<level>", else `0x01 ‖ F(trust_basis)` in full. An empty committer always takes the full form.
func encTrustBasisV7(in digestInputs) ([]byte, error) {
	if in.c.Committer != "" {
		if level, ok := strings.CutPrefix(in.c.TrustBasis, in.c.Committer+":"); ok {
			return be64Frame([]byte{0x00}, []byte(level)), nil
		}
	}
	return be64Frame([]byte{0x01}, []byte(in.c.TrustBasis)), nil
}

func checkV5Fields(f CommitmentDigestFields) error {
	if f.Env != nil {
		return refuse("v5_refuses_env")
	}
	return nil
}

func checkV6Fields(f CommitmentDigestFields) error {
	if err := checkV7Fields(f); err != nil {
		return err
	}
	if f.Env != nil && f.GoverningDocSha256 == nil {
		return refuse("env_without_governing_doc")
	}
	return nil
}

// checkV7Fields checks only the env's value: under v7 the env stands on its own, with or without a
// governing document.
func checkV7Fields(f CommitmentDigestFields) error {
	if f.Env == nil {
		return nil
	}
	_, err := envOf([]byte(*f.Env))
	return err
}

func checkV8Fields(f CommitmentDigestFields) error {
	if err := checkV7Fields(f); err != nil {
		return err
	}
	if err := checkBodyHash(f.ItemsHash, "items_hash_missing"); err != nil {
		return err
	}
	if err := checkBodyHash(f.RequesterHash, "requester_hash_missing"); err != nil {
		return err
	}
	return checkCriticalTypes(f.CriticalTypes)
}

// v5Fields are fields 9-11 as v5 reads them from the commitment itself.
func v5Fields(c Commitment) (CommitmentDigestFields, error) {
	sel, err := selectionSlot(c)
	if err != nil {
		return CommitmentDigestFields{}, err
	}
	return CommitmentDigestFields{SelectionDigest: sel, GateDigest: c.CertificateDigest, GoverningDocSha256: c.GoverningDocSha256}, nil
}

// projectV5 reads a commitment under v5: no Gate body and no env, and raw trailers, when held, are the only
// source of the governing document.
func projectV5(c Commitment, _ bool) (Commitment, CommitmentDigestFields, error) {
	var none CommitmentDigestFields
	if c.GateBody != nil {
		return c, none, refuse("v5_refuses_gate_block")
	}
	if c.Env != nil {
		return c, none, refuse("v5_refuses_env")
	}
	if c.Trailers != nil {
		t, err := DecodeCommitmentTrailers(c.Trailers, SchemeV5)
		if err != nil {
			return c, none, err
		}
		if c.GoverningDocSha256 != nil && !bytes.Equal(c.GoverningDocSha256, t.GoverningDocSha256) {
			return c, none, refuse("governing_doc_disagrees_with_trailer")
		}
		c.GoverningDocSha256 = t.GoverningDocSha256
	}
	f, err := v5Fields(c)
	return c, f, err
}

// projectV6 reads a commitment under v6. Fields 10-12 come from the trailers only. nil Trailers is a served
// commitment: its projection is rebuilt into the trailer run (#420), which is then the only source, so
// nothing beside it is compared.
func projectV6(c Commitment, _ bool) (Commitment, CommitmentDigestFields, error) {
	var none CommitmentDigestFields
	sel, err := selectionSlot(c)
	if err != nil {
		return c, none, err
	}
	raw := c.Trailers
	if raw == nil {
		raw, err = ServedCommitmentTrailers(c.GateBody, c.GoverningDocSha256, c.Env)
		if err != nil {
			return c, none, err
		}
		c.GoverningDocSha256 = nil
	} else if c.GateBody != nil || c.Env != nil {
		return c, none, refuse("served_projection_beside_trailers")
	}
	t, err := DecodeCommitmentTrailers(raw, SchemeV6)
	if err != nil {
		return c, none, err
	}
	if c.GoverningDocSha256 != nil && !bytes.Equal(c.GoverningDocSha256, t.GoverningDocSha256) {
		return c, none, refuse("governing_doc_disagrees_with_trailer")
	}
	if c.CertificateDigest != nil && !bytes.Equal(c.CertificateDigest, t.GateDigest) {
		return c, none, refuse("gate_digest_disagrees_with_trailer")
	}
	return c, CommitmentDigestFields{SelectionDigest: sel, GateDigest: t.GateDigest, GoverningDocSha256: t.GoverningDocSha256, Env: t.Env}, nil
}

// projectV7 reads a commitment under v7: the exact Gate body v2 or v3 (GateV2) and the env are both
// required, and a Gate body v1 beside or instead of it is refused. Field 10 is the digest recomputed over the
// body, never one carried beside it. A person_decided body is refused unless the caller runs the reader rule.
//
// A nil Explanation is read as the empty list here. The published digest alone would hide a person_decision
// entry someone stripped, so a non-empty digest without its entries does not match.
func projectV7(c Commitment, personReader bool) (Commitment, CommitmentDigestFields, error) {
	var none CommitmentDigestFields
	switch {
	case c.Trailers != nil:
		return c, none, refuse("v7_trailers_not_read")
	case c.GateBody != nil && c.GateV2 != nil:
		return c, none, refuse("gate_v1_and_v2")
	case c.GateBody != nil:
		return c, none, refuse("v7_refuses_gate_body_v1")
	case c.GateV2 == nil:
		return c, none, refuse("v7_gate_v2_missing")
	case len(c.GateV2) > 0 && c.GateV2[0] == GateBodyV4Version: // sealed under v8 only
		return c, none, refuse("gate_seal_body_unknown_version")
	}
	body, err := DecodeGateSealBody(c.GateV2)
	if err != nil {
		return c, none, err
	}
	if body.personSealed() && !personReader {
		return c, none, refuse("seal_person_decided_unchecked")
	}
	if c.Env == nil {
		return c, none, refuse("v7_env_missing")
	}
	if _, err := envOf([]byte(*c.Env)); err != nil {
		return c, none, err
	}
	digest := body.Digest()
	if c.CertificateDigest != nil && !bytes.Equal(c.CertificateDigest, digest[:]) {
		return c, none, refuse("gate_digest_disagrees_with_trailer")
	}
	sel, err := selectionSlot(c)
	if err != nil {
		return c, none, err
	}
	if c.Explanation == nil {
		c.Explanation = []ExplanationEntry{}
	}
	return c, CommitmentDigestFields{SelectionDigest: sel, GateDigest: digest[:], GoverningDocSha256: c.GoverningDocSha256, Env: c.Env}, nil
}

// projectV8 reads a commitment under v8: v7's members with the Gate body optional, and items and the requester,
// each checked against its own body when the body is there. A record with a critical item this reader does not
// know is refused (unknown_item): its answer may depend on that item.
func projectV8(c Commitment, personReader bool) (Commitment, CommitmentDigestFields, error) {
	var none CommitmentDigestFields
	switch {
	case c.Trailers != nil:
		return c, none, refuse("v8_trailers_not_read")
	case c.GateBody != nil:
		return c, none, refuse("public_gate_v1")
	case c.Env == nil:
		return c, none, refuse("public_env_missing")
	case c.GateV2 == nil && c.CertificateDigest != nil:
		// The body is slot 10's only source: a digest given alone (even an empty one) would be signed
		// as nothing and every Gate rule skipped, so it is refused, never ignored (audit 188 F1).
		return c, none, refuse("gate_digest_without_body")
	}
	f := CommitmentDigestFields{GoverningDocSha256: c.GoverningDocSha256, Env: c.Env}
	if c.GateV2 != nil {
		body, err := DecodeGateSealBody(c.GateV2)
		if err != nil {
			return c, none, err
		}
		if body.personSealed() && !personReader {
			return c, none, refuse("seal_person_decided_unchecked")
		}
		digest := body.Digest()
		f.GateDigest = digest[:]
	} else if slices.ContainsFunc(c.Explanation, func(e ExplanationEntry) bool { return e.Kind == PersonDecisionKind }) {
		return c, none, refuse("person_decision_without_gate")
	}
	if c.CertificateDigest != nil && !bytes.Equal(c.CertificateDigest, f.GateDigest) {
		return c, none, refuse("gate_digest_disagrees_with_trailer")
	}
	var err error
	if f.SelectionDigest, err = selectionSlot(c); err != nil {
		return c, none, refuse("selection_body")
	}
	if f.ItemsHash, f.CriticalTypes, err = servedItems(c.Items); err != nil {
		return c, none, err
	}
	if f.RequesterHash, err = servedRequester(c.Requester); err != nil {
		return c, none, err
	}
	if err := refuseUnknownItem(f.CriticalTypes); err != nil {
		return c, none, err
	}
	if c.Explanation == nil { // as in projectV7
		c.Explanation = []ExplanationEntry{}
	}
	return c, f, nil
}
