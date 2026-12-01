// Package flowdiff detects a release that starts sending data somewhere new
// through capabilities its package already had.
//
// capgate's capability diff stays quiet when a package that already makes
// network requests adds one more request to an attacker's host, or when a
// mail client that already sends mail gains a hardcoded Bcc. Those are the
// shapes of the @solana/web3.js, xrpl and postmark-mcp compromises. flowdiff
// closes that gap with two pieces:
//
//   - Summarize walks a package's scripts once and stores a compact,
//     deterministic summary in the fingerprint: the constant destinations,
//     recipients and remote code sources found at the destination slots of
//     known sinks (fetch, http.request, axios, sendEmail, eth_sendTransaction,
//     script.src and so on), recipient-keyed email literals, and a
//     package-wide inventory of host, email and wallet address literals,
//     plus the global APIs the package replaces (window.fetch,
//     XMLHttpRequest.prototype.open, ethereum.request and the like).
//   - Diff compares the summary of a release with the summary of its trusted
//     predecessor and reports tiered findings. Tier 1 is quarantine grade: a
//     sink slot gained an identity the predecessor never used at any sink.
//     Tier 2 is warn grade. Tier 3 is information, chiefly new literals in the
//     inventory, which cannot tell a destination from a docs link or a data
//     table, and new global API hooks, which stay at Tier 3 until that rule
//     is calibrated.
//
// Identities are exact. A URL is reduced to its host, or to its host plus the
// tenant part of the path on shared infrastructure (a CDN package, a Discord
// webhook, an S3 bucket), so that one tenant of a shared service never vouches
// for another. Only the predecessor's own sink slots and the policy's allowed
// egress hosts lower a sink finding: the same identity at another sink, a
// host on a registrable domain the predecessor sent to (never on shared
// infrastructure), or a recipient it already named. A mention elsewhere,
// such as a docs link, never vouches for a destination.
//
// What flowdiff does not claim. It is not a data-flow analysis in the sound
// sense. It reads the analyzer's token stream with local heuristics: a sink is
// recognized by its callee chain, a destination by the literal in its argument
// slot, and an object argument is resolved one hop through a declaration in
// the same file and scope. It sees nothing that is computed at run time,
// built across files, passed through a wrapper function, or hidden by an
// obfuscator, and it does not read JSON, YAML or shell files. It targets
// hand-written injections into code that already had the capability, which is
// what the real incidents were; the existing capability, obfuscation and egress
// rules remain the backstop for everything else.
//
// The summary format is versioned by Version, independently of the analyzer
// version. Diff only compares summaries of the same version and fails open
// (no findings) when the predecessor has no summary.
package flowdiff
