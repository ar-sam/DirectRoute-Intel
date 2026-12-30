import Darwin
import Foundation

struct RuleConflict: Equatable, Sendable {
  enum Kind: String, Sendable {
    case shadowedByBlock
    case shadowedByExact
    case shadowedByLongerSuffix
    case duplicateTargetDifferentAction
  }

  let ruleID: String
  let target: String
  let shadowedByRuleID: String
  let shadowedByTarget: String
  let kind: Kind
}

struct CompiledRuleSet: Sendable {
  let wireRules: [WireRule]
  let effectivelyEnabledIDs: Set<String>
  let conflicts: [RuleConflict]
  let estimatedWireBytes: Int
}

enum RuleCompiler {
  /// Computes the set of rule IDs that are effectively enabled in the v6 DAG.
  /// A rule is effectively enabled iff:
  /// - `rule.enabled == true`, AND
  /// - `rule.independentlyPinned == true` OR `rule.parentRuleIDs.isEmpty` OR at least one parent is effectively enabled.
  static func effectivelyEnabledRuleIDs(for rules: [RuleDTO]) -> Set<String> {
    var byUUID: [UUID: RuleDTO] = [:]
    byUUID.reserveCapacity(rules.count)
    for r in rules {
      if let u = UUID(uuidString: r.id) {
        byUUID[u] = r
      }
    }

    var memo: [String: Bool] = [:]
    var visiting = Set<String>()

    func isEffectivelyEnabled(_ rule: RuleDTO) -> Bool {
      if let cached = memo[rule.id] { return cached }
      guard rule.enabled else {
        memo[rule.id] = false
        return false
      }
      if rule.independentlyPinned || rule.parentRuleIDs.isEmpty {
        memo[rule.id] = true
        return true
      }
      // Cycle guard in case an unvalidated graph is passed directly.
      guard visiting.insert(rule.id).inserted else {
        return false
      }
      defer { visiting.remove(rule.id) }

      let anyParentEnabled = rule.parentRuleIDs.contains { pid in
        guard let parent = byUUID[pid] else { return false }
        return isEffectivelyEnabled(parent)
      }
      memo[rule.id] = anyParentEnabled
      return anyParentEnabled
    }

    var result = Set<String>()
    for r in rules where isEffectivelyEnabled(r) {
      result.insert(r.id)
    }
    return result
  }

  /// Compiles a v6 rule graph into flat `WireRule` entries, detects 6-tier precedence
  /// conflicts mirroring `daemon/internal/policy/policy.go`, and estimates wire JSON size.
  static func compile(_ rules: [RuleDTO], maxRules: Int = AppConstants.maxRules) -> CompiledRuleSet {
    let validated = RuleGraphValidator.validate(rules, maxRules: maxRules).rules
    let effectiveIDs = effectivelyEnabledRuleIDs(for: validated)
    let activeRules = validated.filter { effectiveIDs.contains($0.id) }

    var wireRules: [WireRule] = []
    wireRules.reserveCapacity(activeRules.count)
    for r in activeRules {
      wireRules.append(WireRule(from: r))
    }

    let conflicts = detectConflicts(in: activeRules)

    let encoder = JSONEncoder()
    let estimatedBytes = (try? encoder.encode(wireRules).count) ?? 0

    return CompiledRuleSet(
      wireRules: wireRules,
      effectivelyEnabledIDs: effectiveIDs,
      conflicts: conflicts,
      estimatedWireBytes: estimatedBytes
    )
  }

  /// Returns non-`independentlyPinned` child rules whose ONLY parent is `parentID`.
  static func unsharedOrphans(deleting parentID: String, in rules: [RuleDTO]) -> [RuleDTO] {
    guard let parentUUID = UUID(uuidString: parentID) else { return [] }
    return rules.filter { rule in
      guard !rule.independentlyPinned, !rule.parentRuleIDs.isEmpty else { return false }
      return rule.parentRuleIDs.count == 1 && rule.parentRuleIDs[0] == parentUUID
    }
  }

  /// Returns direct 1-level child rules referencing `parentID` (for UI expansion).
  static func directChildren(of parentID: String, in rules: [RuleDTO]) -> [RuleDTO] {
    guard let parentUUID = UUID(uuidString: parentID) else { return [] }
    return rules.filter { $0.parentRuleIDs.contains(parentUUID) }
  }

  /// Mirrors `policy.go` 6-tier precedence:
  /// Tier 1: Protected Local -> Direct (not a user rule conflict)
  /// Tier 2: Block (Exact / Suffix / CIDR)
  /// Tier 3: Exact Host
  /// Tier 4: Reverse-Label Suffix (`.domain` / `.wildcard`, longest suffix wins)
  /// Tier 5: CIDR / IP
  /// Tier 6: Unlisted default (`strictUnlisted ? Block : VPN`)
  static func detectConflicts(in activeRules: [RuleDTO]) -> [RuleConflict] {
    var conflicts: [RuleConflict] = []
    var seenKeys = Set<String>()

    func appendConflict(_ c: RuleConflict) {
      let key = "\(c.ruleID)|\(c.shadowedByRuleID)|\(c.kind.rawValue)"
      if seenKeys.insert(key).inserted {
        conflicts.append(c)
      }
    }

    var blockExact: [String: RuleDTO] = [:]
    var blockDomain: [String: RuleDTO] = [:]
    var blockWildcard: [String: RuleDTO] = [:]
    var exactByTarget: [String: RuleDTO] = [:]
    var domainByTarget: [String: RuleDTO] = [:]
    var wildcardByTarget: [String: RuleDTO] = [:]
    var ipEntries: [(rule: RuleDTO, prefix: ParsedIPPrefix)] = []
    var cidrEntries: [(rule: RuleDTO, prefix: ParsedIPPrefix)] = []
    var ipByCanonical: [String: RuleDTO] = [:]
    var cidrByCanonical: [String: RuleDTO] = [:]

    for r in activeRules {
      switch r.kind {
      case .exact:
        if let existing = exactByTarget[r.target], existing.action != r.action {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: existing.id,
              shadowedByTarget: existing.target,
              kind: .duplicateTargetDifferentAction
            ))
        } else {
          exactByTarget[r.target] = r
        }
        if r.action == .block {
          blockExact[r.target] = r
        }
      case .domain:
        let bare = DomainNormalizer.stripWildcard(r.target)
        if let existing = domainByTarget[bare], existing.action != r.action {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: existing.id,
              shadowedByTarget: existing.target,
              kind: .duplicateTargetDifferentAction
            ))
        } else {
          domainByTarget[bare] = r
        }
        if r.action == .block {
          blockDomain[bare] = r
        }
      case .wildcard:
        let bare = DomainNormalizer.stripWildcard(r.target)
        if let existing = wildcardByTarget[bare], existing.action != r.action {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: existing.id,
              shadowedByTarget: existing.target,
              kind: .duplicateTargetDifferentAction
            ))
        } else {
          wildcardByTarget[bare] = r
        }
        if r.action == .block {
          blockWildcard[bare] = r
        }
      case .ip:
        if let parsed = ParsedIPPrefix.parse(r.target, defaultFullMask: true) {
          let key = parsed.canonicalKey
          if let existing = ipByCanonical[key], existing.action != r.action {
            appendConflict(
              RuleConflict(
                ruleID: r.id,
                target: r.target,
                shadowedByRuleID: existing.id,
                shadowedByTarget: existing.target,
                kind: .duplicateTargetDifferentAction
              ))
          } else {
            ipByCanonical[key] = r
          }
          ipEntries.append((r, parsed))
        }
      case .cidr:
        if let parsed = ParsedIPPrefix.parse(r.target, defaultFullMask: false) {
          let key = parsed.canonicalKey
          if let existing = cidrByCanonical[key], existing.action != r.action {
            appendConflict(
              RuleConflict(
                ruleID: r.id,
                target: r.target,
                shadowedByRuleID: existing.id,
                shadowedByTarget: existing.target,
                kind: .duplicateTargetDifferentAction
              ))
          } else {
            cidrByCanonical[key] = r
          }
          cidrEntries.append((r, parsed))
        }
      }
    }

    // Check domain/exact/wildcard shadowing against Block (Tier 2), Exact (Tier 3), and longer Suffix (Tier 4).
    for r in activeRules where r.kind == .domain || r.kind == .wildcard || r.kind == .exact {
      let bare = DomainNormalizer.stripWildcard(r.target)

      if r.action != .block {
        // Exact block shadows exact and domain rules for the same apex (NOT wildcard `*.apex`).
        if r.kind != .wildcard, let blk = blockExact[bare] {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: blk.id,
              shadowedByTarget: blk.target,
              kind: .shadowedByBlock
            ))
          continue
        }
        // `.domain` block matches apex AND all subdomains.
        if let blk = matchingSuffix(for: bare, in: blockDomain, includeExact: true) {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: blk.id,
              shadowedByTarget: blk.target,
              kind: .shadowedByBlock
            ))
          continue
        }
        // `.wildcard` block matches subdomains strictly (plus an identical wildcard rule).
        if let blk = matchingSuffix(
          for: bare,
          in: blockWildcard,
          includeExact: r.kind == .wildcard
        ) {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: blk.id,
              shadowedByTarget: blk.target,
              kind: .shadowedByBlock
            ))
          continue
        }
      }

      // Exact rule shadows `.domain` for the apex host only (never `.wildcard`).
      if r.kind == .domain {
        if let ex = exactByTarget[bare], ex.action != r.action {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: ex.id,
              shadowedByTarget: ex.target,
              kind: .shadowedByExact
            ))
        }
      }

      if r.kind == .domain || r.kind == .wildcard {
        // A `.wildcard` rule on the same bare domain overrides subdomains of a `.domain` rule.
        if r.kind == .domain, let wild = wildcardByTarget[bare], wild.action != r.action {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: wild.id,
              shadowedByTarget: wild.target,
              kind: .shadowedByLongerSuffix
            ))
        }
        // Strictly longer `.domain` suffix rule with a different action.
        if let longer = domainByTarget.first(where: { key, candidate in
          key != bare && key.hasSuffix("." + bare) && candidate.action != r.action
        })?.value {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: longer.id,
              shadowedByTarget: longer.target,
              kind: .shadowedByLongerSuffix
            ))
        } else if let longerWild = wildcardByTarget.first(where: { key, candidate in
          key != bare && key.hasSuffix("." + bare) && candidate.action != r.action
        })?.value {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: longerWild.id,
              shadowedByTarget: longerWild.target,
              kind: .shadowedByLongerSuffix
            ))
        }
      }
    }

    // Check IP / CIDR conflicts and shadowing (Tier 2 Block + Tier 5 longest-prefix match).
    for (r, pfx) in ipEntries {
      if r.action != .block {
        if let blkIP = ipEntries.first(where: {
          $0.rule.id != r.id && $0.rule.action == .block && $0.prefix.canonicalKey == pfx.canonicalKey
        })?.rule {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: blkIP.id,
              shadowedByTarget: blkIP.target,
              kind: .shadowedByBlock
            ))
          continue
        }
        if let blkCIDR = cidrEntries.first(where: {
          $0.rule.action == .block && $0.prefix.contains(pfx)
        })?.rule {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: blkCIDR.id,
              shadowedByTarget: blkCIDR.target,
              kind: .shadowedByBlock
            ))
          continue
        }
      }
    }

    for (r, pfx) in cidrEntries {
      if r.action != .block {
        if let blkCIDR = cidrEntries.first(where: {
          $0.rule.id != r.id && $0.rule.action == .block && $0.prefix.contains(pfx)
        })?.rule {
          appendConflict(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: blkCIDR.id,
              shadowedByTarget: blkCIDR.target,
              kind: .shadowedByBlock
            ))
          continue
        }
      }
      // Narrower IP rule with different action overrides part of this CIDR.
      if let specificIP = ipEntries.first(where: {
        $0.rule.action != r.action && pfx.contains($0.prefix)
      })?.rule {
        appendConflict(
          RuleConflict(
            ruleID: r.id,
            target: r.target,
            shadowedByRuleID: specificIP.id,
            shadowedByTarget: specificIP.target,
            kind: .shadowedByExact
          ))
      }
      // Strictly narrower CIDR with different action overrides part of this CIDR.
      if let narrower = cidrEntries.first(where: {
        $0.rule.id != r.id
          && $0.rule.action != r.action
          && $0.prefix.prefixLen > pfx.prefixLen
          && pfx.contains($0.prefix)
      })?.rule {
        appendConflict(
          RuleConflict(
            ruleID: r.id,
            target: r.target,
            shadowedByRuleID: narrower.id,
            shadowedByTarget: narrower.target,
            kind: .shadowedByLongerSuffix
          ))
      }
    }

    return conflicts
  }

  private struct ParsedIPPrefix {
    let isIPv6: Bool
    let bytes: [UInt8]
    let prefixLen: Int

    var canonicalKey: String {
      "\(isIPv6 ? 6 : 4)/\(prefixLen)/\(bytes.map { String(format: "%02x", $0) }.joined())"
    }

    func contains(_ other: ParsedIPPrefix) -> Bool {
      guard isIPv6 == other.isIPv6, prefixLen <= other.prefixLen else { return false }
      let fullBytes = prefixLen / 8
      let remBits = prefixLen % 8
      for i in 0..<fullBytes where bytes[i] != other.bytes[i] {
        return false
      }
      if remBits > 0 {
        let mask = UInt8(0xFF << (8 - remBits))
        if (bytes[fullBytes] & mask) != (other.bytes[fullBytes] & mask) {
          return false
        }
      }
      return true
    }

    static func parse(_ raw: String, defaultFullMask: Bool) -> ParsedIPPrefix? {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
      guard parts.count == 1 || parts.count == 2 else { return nil }
      var addrStr = String(parts[0])
      if addrStr.hasPrefix("[") && addrStr.hasSuffix("]") {
        addrStr = String(addrStr.dropFirst().dropLast())
      }

      var v4 = in_addr()
      if inet_pton(AF_INET, addrStr, &v4) == 1 {
        let pfxLen: Int
        if parts.count == 2 {
          guard let n = Int(parts[1]), (0...32).contains(n) else { return nil }
          pfxLen = n
        } else if defaultFullMask {
          pfxLen = 32
        } else {
          return nil
        }
        let rawBytes = withUnsafeBytes(of: &v4) { Array($0) }
        return ParsedIPPrefix(isIPv6: false, bytes: maskBytes(rawBytes, prefixLen: pfxLen), prefixLen: pfxLen)
      }

      var v6 = in6_addr()
      if inet_pton(AF_INET6, addrStr, &v6) == 1 {
        let pfxLen: Int
        if parts.count == 2 {
          guard let n = Int(parts[1]), (0...128).contains(n) else { return nil }
          pfxLen = n
        } else if defaultFullMask {
          pfxLen = 128
        } else {
          return nil
        }
        let rawBytes = withUnsafeBytes(of: &v6) { Array($0) }
        return ParsedIPPrefix(isIPv6: true, bytes: maskBytes(rawBytes, prefixLen: pfxLen), prefixLen: pfxLen)
      }

      return nil
    }

    private static func maskBytes(_ input: [UInt8], prefixLen: Int) -> [UInt8] {
      var out = input
      let fullBytes = prefixLen / 8
      let remBits = prefixLen % 8
      if fullBytes < out.count {
        if remBits > 0 {
          let mask = UInt8(0xFF << (8 - remBits))
          out[fullBytes] &= mask
          for i in (fullBytes + 1)..<out.count {
            out[i] = 0
          }
        } else {
          for i in fullBytes..<out.count {
            out[i] = 0
          }
        }
      }
      return out
    }
  }

  private static func matchingSuffix(
    for host: String,
    in map: [String: RuleDTO],
    includeExact: Bool = true
  ) -> RuleDTO? {
    if includeExact, let hit = map[host] { return hit }
    var idx = host.firstIndex(of: ".")
    while let dot = idx {
      let suffix = String(host[host.index(after: dot)...])
      if let hit = map[suffix] { return hit }
      idx = host[host.index(after: dot)...].firstIndex(of: ".")
    }
    return nil
  }
}
