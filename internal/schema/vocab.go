package schema

import (
	"regexp"
	"strings"

	"github.com/Vibherpunk/airlock/internal/detector"
)

// Scan-and-pass inversion for protocol vocabulary fields (mime, type,
// model): known vocabulary passes, unknown vocabulary passes too when
// it is clean, and blocks only on a sensitive finding (name, entity,
// email, date, SSN, secret, ...). Unknown-but-clean values are counted
// in WalkResult.UnknownVocabPassed and audit-collapsed to "other"
// (SanitizeMimeKind) so new vendor vocabulary is visible in audit
// without ever logging the client-controlled value, and without
// breaking legitimate traffic the allowlist has not caught up with
// (vnd.github+json, docker/oci manifests, google-apps, x-parquet,
// text/x-go, Qwen/Qwen2.5-Coder, minimax, baidu/ernie, credit-card /
// date-time domain types in tool input).

func noteUnknownVocab(res *WalkResult, kind string) {
	if res.UnknownVocabPassed == nil {
		res.UnknownVocabPassed = make(map[string]int)
	}
	res.UnknownVocabPassed[kind]++
}

// vocabBlockingFinding reports whether a detector finding in a
// mime/type/model value blocks. Name/entity/email/date and every
// other sensitive category block; device/network identifier shapes
// (MAC/UUID/IP) and high-entropy heuristics do not, because model and
// mime vocabulary legitimately contains hash/version/IP-shaped tokens.
func vocabBlockingFinding(f detector.Finding, opts Options) bool {
	if opts.BlockSet[f.Category] {
		return true
	}
	if classifyFinding(f, opts) == actionIgnore {
		return false
	}
	switch f.Category {
	case detector.CatSecretHeuristic:
		return false
	case detector.CatIdentity:
		for _, p := range []string{"mac_", "uuid_", "ipv4_", "ipv6_", "device_uuid"} {
			if strings.HasPrefix(f.RuleID, p) {
				return false
			}
		}
		return true
	default:
		return true
	}
}

// knownVocabTokens are segments of legitimate mime/type/model
// vocabulary. A person-slug finding composed entirely of known tokens
// (Qwen/Qwen, minimax/minimax, baidu/ernie, vnd.github) is a false
// positive; a finding containing any unknown segment (claude-jane,
// jane-public) still blocks.
var knownVocabTokens = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
qwen minimax baidu ernie openai anthropic google meta llama mistral
mistralai deepseek grok claude sonnet opus haiku gemini gpt oss
cohere command ai21 jamba amazon nova microsoft phi nvidia nemotron
nousresearch hermes perplexity sonar xai moonshot kimi zhipu glm
alibaba tongyi bytedance doubao tencent hunyuan yi stepfun step
internlm baichuan chatglm vicuna alpaca wizardlm falcon mpt bloom
opt pythia dolly stablelm zephyr openchat neuralchat starling
solar upstage reka inflection pi01 c4ai aya exaone hyperclova
github docker oci google apps parquet go golang python java rust
javascript typescript ruby php swift kotlin scala haskell erlang
elixir clojure perl lua julia matlab fortran cobol assembly wasm
credit debit card date time email phone postal street full first
last user name password currency amount percentage boolean integer
number string object array null uuid uri url hostname ipv4 ipv6
mac address invoice patient customer order payment subscription
product account transaction shipment delivery appointment booking
ticket event message notification document file image audio video
text plain html json xml csv markdown pdf png jpeg gif webp svg
zip gzip tar epub ndjson yaml toml protobuf grpc msgpack cbor
avro arrow sqlite dicom fhir hl7 vnd x ms apple adobe microsoft
mozilla opera samsung lg htc nokia sony canon nikon kodak fuji
manifest index layer config blob digest registry repository
distribution rootfs diff oci docker container image build snapshot
coder instruct chat base mini nano pro flash lite max plus turbo
preview latest thinking reasoning vision multimodal embedding
rerank moderation transcription translation speech whisper dall
sora veo imagen flux stable diffusion midjourney runway pika
kling luma hailuo minimax hailuo video audio music voice clone
free paid standard advanced basic premium enterprise personal
team business developer api sdk cli web mobile desktop server
client cloud local remote hybrid edge gateway proxy router
thing things stuff widget gadget object item openxmlformats
officedocument wordprocessingml spreadsheetml presentationml
opendocument macroenabled document sheet presentation spreadsheet
binary template templates
`) {
		m[w] = true
	}
	return m
}()

func vocabSegments(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

func isNumericVocabSegment(seg string) bool {
	hasDigit := false
	for i := 0; i < len(seg); i++ {
		if seg[i] >= '0' && seg[i] <= '9' {
			hasDigit = true
		} else if seg[i] < 'a' || seg[i] > 'z' {
			return false
		}
	}
	// Pure numbers and short version/size tokens (4o, m2, 32b, a3b,
	// v2, 2411, 20250514) are vocabulary, not names.
	return hasDigit && len(seg) <= 10
}

// findingAllKnownVocab reports whether every alpha segment of a
// person-slug finding is known vocabulary / numeric.
func findingAllKnownVocab(f detector.Finding) bool {
	if f.Category != "person" {
		return false
	}
	segs := vocabSegments(f.Value)
	if len(segs) == 0 {
		return false
	}
	for _, seg := range segs {
		if knownVocabTokens[seg] || isNumericVocabSegment(seg) {
			continue
		}
		return false
	}
	return true
}

// filterVocabFindings drops model-date DOB findings (unified
// detector.DatedModelDateSpan) and known-vocabulary person-slug
// false positives from a vocab value scan.
func filterVocabFindings(s string, findings []detector.Finding) []detector.Finding {
	ds, de, dated := detector.DatedModelDateSpan(s)
	out := findings[:0]
	for _, f := range findings {
		if dated && f.RuleID == "identity_dob_bare" && !f.FromShadow &&
			f.Start < de && f.End > ds {
			continue
		}
		if findingAllKnownVocab(f) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// macBrakeKeys are structured keys whose value is an object hash, not
// a MAC: {"commit":"abc123def456"}, {"image":"..."}, {"etag":"..."}.
var macBrakeKeys = map[string]bool{
	"commit": true, "git": true, "sha": true, "sha1": true,
	"sha256": true, "sha512": true, "hash": true, "revision": true,
	"rev": true, "blob": true, "tree": true, "object": true,
	"checksum": true, "digest": true, "fingerprint": true,
	"container": true, "image": true, "build": true, "etag": true,
	"md5": true, "md5sum": true, "snapshot": true, "docker": true,
	"oci": true, "layer": true, "manifest": true, "artifact": true,
	"container_id": true, "image_id": true, "image_digest": true,
	"build_id": true, "snapshot_id": true, "commit_hash": true,
	"commit_sha": true, "git_commit": true, "git_sha": true,
}

func filterMacBrakeKey(parentKey string, findings []detector.Finding) []detector.Finding {
	if !macBrakeKeys[strings.ToLower(parentKey)] {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if f.RuleID == "mac_nosep" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// --- known mime vocabulary ----------------------------------------------

// knownMimeSubtypesExtra extends allowedMimeSubtypes with legitimate
// vendor/structured subtypes that must audit verbatim and pass as
// known vocabulary. Unknown clean subtypes still pass via the
// inversion; they audit as type/other and count as unknown.
var knownMimeSubtypesExtra = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Fields(`
vnd.github+json vnd.github.v3+json vnd.github.v3.raw vnd.github.v3.html
vnd.docker.distribution.manifest.v2+json
vnd.docker.distribution.manifest.list.v2+json
vnd.docker.image.rootfs.diff.tar.gzip vnd.docker.container.image.v1+json
vnd.oci.image.manifest.v1+json vnd.oci.image.index.v1+json
vnd.oci.image.layer.v1.tar vnd.oci.image.layer.v1.tar+gzip
vnd.oci.image.layer.v1.tar+zstd vnd.oci.image.config.v1+json
vnd.oci.empty.v1+json
vnd.google-apps.document vnd.google-apps.spreadsheet
vnd.google-apps.presentation vnd.google-apps.drawing
vnd.google-apps.form vnd.google-apps.folder vnd.google-apps.file
vnd.google-apps.script vnd.google-apps.site vnd.google-apps.map
vnd.google-apps.photo vnd.google-apps.video vnd.google-apps.audio
vnd.google-apps.shortcut vnd.google-apps.drive-sdk
x-parquet x-go x-golang x-rust x-ruby x-php x-swift x-kotlin
x-scala x-haskell x-erlang x-elixir x-clojure x-perl x-lua
x-julia x-matlab x-fortran x-cobol x-asm x-assembly
vnd.ms-excel.sheet.macroenabled.12 vnd.ms-excel.sheet.binary.macroenabled.12
vnd.ms-word.document.macroenabled.12 vnd.ms-powerpoint.presentation.macroenabled.12
vnd.android.package-archive vnd.apple.installer+xml vnd.apple.mpegurl
vnd.mozilla.xul+xml vnd.wap.wml vnd.cups-pdf vnd.amazon.ebook
vnd.audible.aax vnd.dolby.dd-raw vnd.dts vnd.dts.hd
vnd.openxmlformats-officedocument.wordprocessingml.template
vnd.openxmlformats-officedocument.spreadsheetml.template
vnd.openxmlformats-officedocument.presentationml.template
vnd.oasis.opendocument.graphics vnd.oasis.opendocument.formula
vnd.oasis.opendocument.database vnd.oasis.opendocument.image
vnd.sun.xml.writer vnd.sun.xml.calc vnd.sun.xml.impress
vnd.ibm.modcap vnd.hp-hpgl vnd.hp-pcl vnd.hp-pclxl
vnd.kde.kword vnd.kde.kspread vnd.kde.kpresenter
vnd.stardivision.writer vnd.stardivision.calc
vnd.visio vnd.ms-visio.drawing vnd.ms-project vnd.ms-works
vnd.ms-fontobject vnd.ms-opentype vnd.ms-tnef vnd.ms-outlook
vnd.ms-powerpoint.template.macroenabled.12
vnd.sony.atrac3 vnd.nintendo.snes.rom vnd.playstation
vnd.valve.source.movie vnd.sealedmedia.softseal.pdf
vnd.fdf vnd.xfdf vnd.adobe.xdp+xml vnd.adobe.xfdf
vnd.iccprofile vnd.unity vnd.unreal vnd.blender
vnd.mapbox-vector-tile vnd.geo+json vnd.hal+json vnd.hal+xml
vnd.collection+json vnd.siren+json vnd.uber+json vnd.json:api
vnd.api+json vnd.problem+json vnd.problem+xml
vnd.docker.distribution.manifest.v1+json
vnd.in-toto+json vnd.slsa.provenance+json vnd.spdx+json
vnd.cyclonedx+json vnd.cyclonedx+xml vnd.sarif+json
vnd.helm.chart.content.v1.tar+gzip vnd.cncf.helm.chart.provenance.v1+json
vnd.oci.image.manifest.v1+tar vnd.oci.image.layer.nondistributable.v1.tar
vnd.oci.image.layer.nondistributable.v1.tar+gzip
vnd.oci.image.layer.nondistributable.v1.tar+zstd
vnd.buildkit.cachecontent.v0 vnd.docker.buildkit.cachecontent.v0
x-ndjson x-json x-xml x-html x-css x-csv x-markdown
x-protobuf x-grpc x-msgpack x-cbor x-avro x-thrift x-capnp
x-flatbuffers x-parquet x-arrow x-feather x-hdf5 x-netcdf
x-matlab-data x-rdata x-spss x-stata x-sas x-excel
x-7z-compressed x-rar-compressed x-zip-compressed x-gzip
x-bzip x-bzip2 x-xz x-lzma x-lz4 x-zstd x-snappy x-brotli
x-tar x-cpio x-ar x-deb x-rpm x-msi x-dmg x-iso9660-image
x-apple-diskimage x-virtualbox-vdi x-qemu-disk x-vmdk
x-executable x-sharedlib x-mach-binary x-elf x-pe x-coff
x-object x-archive x-core x-msdos-program x-msdownload
`) {
		m[t] = true
	}
	return m
}()

func knownMimeBase(base string) bool {
	typ, subtype, ok := strings.Cut(strings.ToLower(strings.TrimSpace(base)), "/")
	if !ok {
		return bareContentKinds[typ]
	}
	if !allowedMimeTypes[typ] {
		return false
	}
	return allowedMimeSubtypes[subtype] || knownMimeSubtypesExtra[subtype]
}

// --- known type vocabulary ----------------------------------------------

var knownTypeValues = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Fields(`
text image document tool-use tool-result thinking redacted-thinking
reasoning message function-call function-call-output function
web-search-call file-search-call code-interpreter-call mcp-call
mcp-list-tools computer-call local-shell-call shell-call
apply-patch-call input-text output-text input-image input-file
input-audio output-audio input-video output-image summary-text
reasoning-text web-search file-search code-interpreter computer-use
cache-control ephemeral base64 url file audio video image-url
image-file refusal annotation citation search-result content
system user assistant developer tool function-call-output
credit-card debit-card date-time date time duration email-address
email phone-number phone postal-address street-address full-name
first-name last-name user-name username password currency amount
percentage boolean integer number string object array null uuid
uri uri-reference url hostname ipv4 ipv6 mac-address regex
json-pointer relative-json-pointer invoice patient customer order
payment subscription product account transaction shipment delivery
appointment booking ticket event notification record resource
person organization org address location place item entry row
column field property attribute value key name id type status
category tag label group role permission policy rule action
create update delete read write list get search query mutation
request response error success failure warning info debug
start end begin finish complete pending approved rejected
active inactive enabled disabled public private internal external
primary secondary default custom standard advanced basic premium
free paid trial enterprise personal team business
application-json application-xml text-plain text-html text-csv
image-png image-jpeg image-gif image-webp image-svg+xml
application-pdf application-zip multipart-form-data
`) {
		m[t] = true
	}
	return m
}()

func knownTypeValue(s string) bool {
	t := strings.ToLower(strings.TrimSpace(s))
	if knownTypeValues[t] {
		return true
	}
	// Underscore / space / dot variants of known hyphenated types:
	// credit_card, credit card, input_text, tool_use.
	canon := strings.NewReplacer("_", "-", " ", "-", ".", "-").Replace(t)
	if knownTypeValues[canon] {
		return true
	}
	// Mime-shaped type values use mime vocabulary.
	if strings.Contains(t, "/") {
		return knownMimeBase(t)
	}
	return false
}

// --- known model vocabulary ---------------------------------------------

var knownModelFamilies = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
qwen minimax baidu ernie openai anthropic google meta llama mistral
mistralai deepseek grok claude sonnet opus haiku gemini gpt oss
cohere command jamba nova phi nemotron hermes sonar kimi glm
tongyi doubao hunyuan yi step internlm baichuan chatglm vicuna
alpaca wizardlm falcon mpt bloom opt pythia dolly stablelm zephyr
openchat neuralchat starling solar reka aya exaone hyperclova
whisper dall sora veo imagen flux runway pika kling luma hailuo
moonshot zhipu alibaba bytedance tencent stepfun ai21 nvidia
microsoft amazon perplexity nousresearch xai infleciton inflection
upstage lg samsung naver kakao rakuten softbank oracle ibm sap
salesforce servicenow workday adobe intuit shopify stripe
`) {
		m[w] = true
	}
	return m
}()

var genericModelTokens = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
coder instruct chat base mini nano pro flash lite max plus turbo
preview latest thinking reasoning vision multimodal embedding
rerank moderation transcription translation speech free paid
standard advanced basic premium enterprise personal team business
it hf gguf awq gptq fp8 fp16 bf16 int4 int8 a3b a7b a14b a22b
moe dense sparse distilled quantized finetuned merged abliterated
uncensored roleplay creative writing code math science legal
medical finance health education general assistant agent tool
function calling search browsing retrieval rag long context
window tokens token context length size small medium large xl xxl
tiny micro compact efficient fast slow quality balanced flagship
frontier open closed weights weight model models ai llm vlm slm
`) {
		m[w] = true
	}
	return m
}()

func knownModelValue(s string) bool {
	segs := vocabSegments(s)
	if len(segs) == 0 {
		return false
	}
	hasFamily := false
	for _, seg := range segs {
		switch {
		case knownModelFamilies[seg]:
			hasFamily = true
		case genericModelTokens[seg], knownVocabTokens[seg],
			isNumericVocabSegment(seg):
		default:
			return false
		}
	}
	return hasFamily
}

// vaultTokenRe matches exactly one vault token: the AIRLOCK_<TAG>_<NN>
// form (including the overflow bucket) and every format-preserving
// synthetic mintFormatPreserving can produce (contact email, 555 phone,
// synthetic card, reserved SSN).
var vaultTokenRe = regexp.MustCompile(`^(AIRLOCK_[A-Z0-9]+_[0-9]+|contact_[0-9]+@example\.com|\+1-555-010-[0-9]{4}|4000-0000-00[0-9]{2}-[0-9]{4}|900-00-[0-9]{4})$`)

// vaultedWholeValue reports whether the entire vocab value is itself a
// vaulted value, as opposed to merely containing a vaulted substring.
// ReplaceKnown replaces the longest vaulted match first, so a whole-value
// match collapses s to exactly one token; a substring match leaves the
// surrounding vocabulary in place. Substring matches must not block:
// in a large session the vault inevitably contains short strings that
// occur inside legitimate model/mime/type vocabulary (e.g. a vaulted
// "spark" inside "muse-spark-1.3-contributor"), and the detector scan
// above already blocks genuinely sensitive slugs (names, emails,
// secrets) embedded in a vocab value.
func vaultedWholeValue(opts Options, s string) bool {
	if opts.Session == nil {
		return false
	}
	replaced := opts.Session.ReplaceKnown(s)
	return replaced != s && vaultTokenRe.MatchString(replaced)
}

// processVocabValue implements scan-and-pass for one mime/type/model
// string. It always returns the value unchanged; sensitive findings
// are appended to res.BlockFindings (fail closed, never redact a
// protocol vocabulary field in place).
func processVocabValue(s, parentKey, kind string, eng *detector.Engine, opts Options, res *WalkResult) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return s
	}
	known := false
	scanValue := s
	switch kind {
	case "mime":
		base := strings.ToLower(strings.TrimSpace(strings.SplitN(trimmed, ";", 2)[0]))
		known = knownMimeBase(base)
		// Whole-value scan, parameters included: a name split
		// across a segment boundary (application/x-jane;public,
		// application/x-jane; public) pairs across the ';' and
		// blocks, exactly as a within-segment slug does. Clean
		// parameters (charset=utf-8, boundary=...) pass; a
		// name/email/secret parameter blocks.
		blocked := false
		for _, f := range filterVocabFindings(trimmed, eng.Scan(trimmed)) {
			if vocabBlockingFinding(f, opts) {
				res.BlockFindings = append(res.BlockFindings, f)
				noteBlockContext(res, parentKey)
				blocked = true
			}
		}
		if blocked {
			return s
		}
		if vaultedWholeValue(opts, s) {
			res.BlockFindings = append(res.BlockFindings, detector.Finding{
				RuleID: "vaulted_value_in_readonly", Category: detector.CatIdentity, Value: s})
			noteBlockContext(res, parentKey)
			return s
		}
		if !known {
			noteUnknownVocab(res, kind)
		}
		return s
	case "type":
		known = knownTypeValue(trimmed)
	case "model":
		known = knownModelValue(trimmed)
	}
	for _, f := range filterVocabFindings(scanValue, eng.Scan(scanValue)) {
		if vocabBlockingFinding(f, opts) {
			res.BlockFindings = append(res.BlockFindings, f)
			noteBlockContext(res, parentKey)
		}
	}
	if len(res.BlockFindings) > 0 {
		return s
	}
	// A vocab value that is itself a vaulted value blocks like other
	// read-only fields; a vaulted substring inside clean vocabulary
	// does not (see vaultedWholeValue).
	if vaultedWholeValue(opts, s) {
		res.BlockFindings = append(res.BlockFindings, detector.Finding{
			RuleID: "vaulted_value_in_readonly", Category: detector.CatIdentity, Value: s})
		noteBlockContext(res, parentKey)
		return s
	}
	if !known {
		noteUnknownVocab(res, kind)
	}
	return s
}
