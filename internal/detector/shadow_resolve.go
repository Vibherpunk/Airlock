package detector

import (
	"sort"
	"strings"
)

// Shadow excess resolution. Invariant: occurrence is the unit of
// counting; category is the unit of action; the two never mix.
// For each normalized value, kept shadow occurrences = max over
// shadow passes of (distinct shadow spans - distinct direct spans),
// floored at 0. Kept occurrences are the highest-action-priority
// ones, emitted with all their category findings. Passes never
// share a counter: each pass rescans the whole string, so a visible
// value is re-seen every pass.

func shadowCategoryPriority(cat string) int {
	switch cat {
	case CatSecret:
		return 100
	case CatIdentity, CatHealth, CatFinance:
		return 80
	case CatSecretAssignment, CatSecretHeuristic, CatFinanceCard, CatFinanceAccount:
		return 60
	case CatPIIContact, CatPath:
		return 40
	case "person", CatEntity, "org", "address", "product", "project":
		return 20
	default:
		return 10
	}
}

type shadowOccurrence struct {
	start, end int
	findings   []Finding
}

func resolveShadowExcess(direct []Finding, passes [][]Finding) []Finding {
	type span struct{ start, end int }
	directOcc := map[string]map[span]bool{}
	directCat := map[string]map[string]map[span]bool{}
	for _, f := range direct {
		v := strings.ToLower(f.Value)
		if directOcc[v] == nil {
			directOcc[v] = map[span]bool{}
			directCat[v] = map[string]map[span]bool{}
		}
		sp := span{f.Start, f.End}
		directOcc[v][sp] = true
		if directCat[v][f.Category] == nil {
			directCat[v][f.Category] = map[span]bool{}
		}
		directCat[v][f.Category][sp] = true
	}
	// Group each pass by normalized value once: per-value rescans of
	// every pass are quadratic on many-distinct-value histories.
	grouped := make([]map[string][]Finding, len(passes))
	values := map[string]bool{}
	for pi, pass := range passes {
		grouped[pi] = map[string][]Finding{}
		for _, f := range pass {
			v := strings.ToLower(f.Value)
			grouped[pi][v] = append(grouped[pi][v], f)
			values[v] = true
		}
	}
	var out []Finding
	for v := range values {
		dOcc := len(directOcc[v])
		type candidate struct {
			passIdx  int
			eOcc     int
			sumECat  int
			maxPrio  int
			occs     []shadowOccurrence
			eCatByCt map[string]int
		}
		var best *candidate
		for pi := range passes {
			occMap := map[span]*shadowOccurrence{}
			var occOrder []span
			catSpans := map[string]map[span]bool{}
			for _, f := range grouped[pi][v] {
				sp := span{f.shadowStart, f.shadowEnd}
				if occMap[sp] == nil {
					occMap[sp] = &shadowOccurrence{start: sp.start, end: sp.end}
					occOrder = append(occOrder, sp)
				}
				occMap[sp].findings = append(occMap[sp].findings, f)
				if catSpans[f.Category] == nil {
					catSpans[f.Category] = map[span]bool{}
				}
				catSpans[f.Category][sp] = true
			}
			eOcc := len(occMap) - dOcc
			if eOcc < 0 {
				eOcc = 0
			}
			eCat := map[string]int{}
			sumECat, maxPrio := 0, 0
			for cat, spans := range catSpans {
				e := len(spans) - len(directCat[v][cat])
				if e < 0 {
					e = 0
				}
				eCat[cat] = e
				sumECat += e
				if e > 0 && shadowCategoryPriority(cat) > maxPrio {
					maxPrio = shadowCategoryPriority(cat)
				}
			}
			cand := &candidate{passIdx: pi, eOcc: eOcc, sumECat: sumECat, maxPrio: maxPrio, eCatByCt: eCat}
			for _, sp := range occOrder {
				cand.occs = append(cand.occs, *occMap[sp])
			}
			if best == nil ||
				cand.eOcc > best.eOcc ||
				(cand.eOcc == best.eOcc && cand.sumECat > best.sumECat) ||
				(cand.eOcc == best.eOcc && cand.sumECat == best.sumECat && cand.maxPrio > best.maxPrio) ||
				(cand.eOcc == best.eOcc && cand.sumECat == best.sumECat && cand.maxPrio == best.maxPrio && cand.passIdx > best.passIdx) {
				best = cand
			}
		}
		if best == nil || best.eOcc == 0 {
			continue
		}
		occs := best.occs
		sort.SliceStable(occs, func(i, j int) bool {
			pi, pj := 0, 0
			ci, cj := 0, 0
			for _, f := range occs[i].findings {
				if p := shadowCategoryPriority(f.Category); p > pi {
					pi = p
				}
				if best.eCatByCt[f.Category] > 0 {
					ci++
				}
			}
			for _, f := range occs[j].findings {
				if p := shadowCategoryPriority(f.Category); p > pj {
					pj = p
				}
				if best.eCatByCt[f.Category] > 0 {
					cj++
				}
			}
			if pi != pj {
				return pi > pj
			}
			if ci != cj {
				return ci > cj
			}
			if len(occs[i].findings) != len(occs[j].findings) {
				return len(occs[i].findings) > len(occs[j].findings)
			}
			return occs[i].start < occs[j].start
		})
		if best.eOcc < len(occs) {
			occs = occs[:best.eOcc]
		}
		for _, occ := range occs {
			out = append(out, occ.findings...)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		vi, vj := strings.ToLower(out[i].Value), strings.ToLower(out[j].Value)
		if vi != vj {
			return vi < vj
		}
		if out[i].shadowStart != out[j].shadowStart {
			return out[i].shadowStart < out[j].shadowStart
		}
		pi, pj := shadowCategoryPriority(out[i].Category), shadowCategoryPriority(out[j].Category)
		if pi != pj {
			return pi > pj
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}
