# Site Scan: a sub-second, LLM-free command and parsing pipeline for a closed-lab web scanner

**Author:** Kevin Armendariz · kevtek.dev lab · 2026-12-22
**System:** Jarvis orchestrator (Ubuntu VM 192.168.88.120) → Kali scanner (Proxmox VM 103, 192.168.88.248) → OWASP Juice Shop + nginx lab targets. All measurements here were taken on the private lab LAN.

## Abstract
Site Scan routes a spoken or typed command to a real web-security scan of a machine on
the operator's own lab network, with **no large language model anywhere in the control or
parsing path**. Command routing uses normalization, regular expressions and RapidFuzz
token-set matching; dispatch reuses a persistent SSH channel; tool output (nmap, httpx,
whatweb, ffuf, nikto, wpscan) is parsed by precompiled regex/JSON; and a deterministic
formula produces a 0-100 score. Over **3000 logged runs** the command→scan-start
path has a p95 of **14.2 ms** and parsing a p95 of **0.391 ms**,
both far under the 1-second requirement. On a 213-phrasing test set (with injected
typos and misheard-voice words) routing accuracy is **95.8%** with a
**0.0% false-match rate** — the share of
junk, ambiguous or target-less inputs that were wrongly routed to an action. The matcher accepts
any host that resolves, public or private; authorization is enforced by the HUD's required
consent form, not by an address filter.

## 1. Problem statement
A live demo needs the gap between "scan 192.168.88.248 quick" and packets leaving the box to
feel instant, and the result parsing to be immediate and identical every time. An LLM router
would add hundreds of milliseconds, non-determinism, and — worst for a security tool — a
non-deterministic safety boundary. The requirement: **command→scan-start p95 < 1 s (ideally
< 300 ms)** and **parse+score < 1 s**, with a scan surface restricted to self-owned lab hosts.
The scan itself is network-bound and explicitly out of the 1-second budget; it is measured
separately.

## 2. System design
![pipeline](PIPE)

Seven stages. Only the scan (Kali tools) is network-bound; everything else is local CPU plus
one persistent-SSH round trip. The matcher and scorer (red) are the two pieces that in a naive
design would call an LLM; here both are deterministic code.

## 3. The math
### 3.1 Fuzzy routing metric
Each phrase is normalized (Unicode NFKC, lower-case, homophone/typo word substitution, spoken
"dot"→"."). Let *Q* be the normalized phrase with its target and mode stripped, and for recipe
*r* let *W(r)* be its trigger phrases. The score of *r* is

&nbsp;&nbsp;&nbsp;*s(r) = max over w∈W(r) of* **token_set_ratio(Q, w)**

RapidFuzz's `token_set_ratio` splits both strings into token sets, forms the sorted
intersection *I* and remainders, and returns the maximum InDel (Levenshtein without
substitution) similarity ratio among *I*, *I*+rest(Q), *I*+rest(w), scaled to 0–100. It is
order- and duplicate-insensitive, which matches how commands are spoken.

The chosen recipe is *r\* = argmax_r s(r)*. It is **dispatched iff**

&nbsp;&nbsp;&nbsp;*s(r\*) ≥ τ* (τ = 60) **and** *s(r\*) − s(r₂) ≥ δ* (δ = 8),

otherwise the system asks a one-line clarification instead of guessing. Two specialization
ties that share a literal token — scan/rescan ("rescan" ⊃ "scan") and scan/status — are
resolved by a marker regex rather than a guess. Targets and mode are extracted by regex; the
target must then resolve to an IPv4 address (public or private).

### 3.2 Scoring formula
Each finding *f* has a severity base weight and an exposure multiplier:

&nbsp;&nbsp;&nbsp;BASE = {critical:45, high:22, medium:8, low:2},&nbsp; EXPOSURE = {unauth:1.6, else:1.0}

&nbsp;&nbsp;&nbsp;*penalty(f) = BASE[sev]·EXPOSURE[exposure]*,&nbsp; *raw = Σ penalty(f)*,&nbsp; **score = round(100·e^(−raw/K))**, K = 55

Exponential decay keeps the score in [0,100], makes the first critical dominate, and is
monotonic: adding a finding can never raise the score. Being deterministic, identical findings
always yield an identical score. Grades: A≥90, B≥80, C≥70, D≥60, else F. Ranking is weakest-link
first: severity, then unauthenticated exposure, then penalty, then location (stable).

### 3.3 Complexity
Matching is *O(R · |Q| · Lₘₐₓ)* with R=5 recipes and short trigger
phrases, i.e. constant-bounded per command (sub-millisecond, §4). Parsing is *O(n)* in the size
of tool output (single pass of precompiled regex / streaming JSON). Scoring and ranking are
*O(m log m)* in the number of findings *m* (typically m < 50).

## 4. Benchmarks
All samples are logged to `bench/*.jsonl`; tables are computed from those files.

| stage | n | mean (ms) | median | p95 | p99 | max |
|---|---|---|---|---|---|---|
| Match (route) | 3000 | 0.060 | 0.059 | 0.077 | 0.096 | 0.29 |
| Parse output | 3000 | 0.282 | 0.323 | 0.391 | 0.471 | 2.38 |
| Score+rank | 3000 | 0.014 | 0.021 | 0.022 | 0.036 | 0.05 |
| Dispatch persistent | 1000 | 11.834 | 11.484 | 14.199 | 15.240 | 29.77 |
| Dispatch fresh-SSH (baseline) | 200 | 127.464 | 127.419 | 134.662 | 136.857 | 155.75 |
| End-to-end (match+dispatch) | 1000 | 11.975 | 11.603 | 14.234 | 15.356 | 26.04 |

![latency](LAT)

![cdf](CDF)

### 4.1 Baseline comparison
Reusing one SSH connection (OpenSSH ControlMaster/ControlPersist) instead of a fresh handshake
per command cuts mean dispatch from **127.5 ms** to
**11.8 ms** — a **11× speedup** — and is what keeps end-to-end
p95 (14.2 ms) comfortably under 300 ms.

![baseline](BASE)

An LLM-based router is **not** measured here (the lab rule forbids LLM calls on this path, and
cost/latency are the point of avoiding it). As a reference, a small hosted-model classification
round trip is typically **300–800 ms** before any scan starts, i.e. 1–2 orders of magnitude
slower than the 0.060 ms fuzzy matcher, and it cannot give a deterministic
safety boundary. This comparison is an estimate from published latencies, not a measured run.

### 4.2 Real scan wall-time (network-bound, reported separately)
| target / mode | n | mean (s) | p95 (s) |
|---|---|---|---|
| 192.168.88.248:3000 quick | 3 | 28.2 | 52.4 |
| 192.168.88.248:8081 full | 1 | 126.7 | 126.7 |
| 192.168.88.248:8081 quick | 3 | 23.5 | 26.2 |

The scan is dominated by nikto and the ffuf wordlist, not by the pipeline; this is why it sits
outside the 1-second budget by design.

## 5. Routing accuracy
Test set: **213** phrasings across five actions plus a reject class, including injected
typos ("scam", "quack", "reort") and misheard-voice words. Predicted class = recipe if routed,
else REJECT.

- Overall accuracy: **95.8%**
- **False-match rate (reject→action): 0.0%** over 23 reject cases — the safety-critical number.

![accuracy](ACC)

Every one of the 9 residual misroutes is fail-safe: it either asks for
clarification, routes to a harmless read-only action (status/report), or runs a plain scan instead
of a rescan of the same named target. No junk or missing-target input was ever dispatched as a scan.

## 6. Findings and score on the lab targets
![scores](SCORES)

| target | score | grade | critical | high | medium | low |
|---|---|---|---|---|---|---|
| 192.168.88.248:8081 | 1 | F | 3 | 1 | 1 | 12 |
| 192.168.88.248:3000 | 93 | A | 0 | 0 | 0 | 2 |

The nginx target deliberately serves `.env`, `.git/` and an unauthenticated admin page and
scores **F**; Juice Shop, a single-page app whose vulnerabilities are application-logic rather
than exposed files/paths, scores high here — a true limitation of an exposure scanner (§7).

## 7. Limitations and threats to validity
- **Scope of findings.** This scanner catches exposure, port and header issues, not app-logic
  bugs (injection, broken auth). Juice Shop's real flaws are invisible to it; a high score is
  not a clean bill of health.
- **ffuf status fidelity.** Paths are classified from ffuf's recorded status; a 301→200 admin
  redirect is recorded as 301 and may be under-rated. A follow-up live-fetch pass would fix it.
- **Accuracy set is synthetic.** 213 templated phrasings approximate, but are not, real speech;
  real STT error patterns may differ.
- **Baseline is one machine, one LAN.** Latencies reflect this hardware; absolute numbers will
  vary, the persistent-vs-fresh ratio less so.
- **LLM baseline is estimated,** not measured.
- **K and weights are expert-set,** not learned; they encode a defensible opinion, not ground truth.

## 8. Self-assessment against the 1-second requirement
| requirement | target | measured (p95) | verdict |
|---|---|---|---|
| command → scan-start | < 1 s (ideal < 300 ms) | 14.2 ms | **PASS** |
| parse result set | < 1 s | 0.391 ms | **PASS** |
| score result set | < 1 s | 0.022 ms | **PASS** |
| no LLM in hot path | required | none present | **PASS** |
| determinism (same in→same score) | required | holds by construction | **PASS** |
| consent before a HUD scan | required | HUD refuses to start without client name + authorization | **PASS** |
| scan runtime | measured separately | see §4.2 | **N/A (by design)** |

## 9. Next steps
Live-fetch unauth confirmation pass; learned score weights from labelled incidents; a real
(consented) STT trace to replace the synthetic accuracy set; streaming findings to the HUD page
as each stage completes.
