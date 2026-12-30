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

    var blockExact: [String: RuleDTO] = [:]
    var blockSuffix: [String: RuleDTO] = [:]
    var exactByTarget: [String: RuleDTO] = [:]
    var suffixByTarget: [String: RuleDTO] = [:]

    for r in activeRules {
      switch r.kind {
      case .exact:
        if let existing = exactByTarget[r.target], existing.action != r.action {
          conflicts.append(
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
      case .domain, .wildcard:
        let bare = DomainNormalizer.stripWildcard(r.target)
        if let existing = suffixByTarget[bare], existing.action != r.action {
          conflicts.append(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: existing.id,
              shadowedByTarget: existing.target,
              kind: .duplicateTargetDifferentAction
            ))
        } else {
          suffixByTarget[bare] = r
        }
        if r.action == .block {
          blockSuffix[bare] = r
        }
      case .ip, .cidr:
        continue
      }
    }

    // Check shadowing against Block (Tier 2) and Exact (Tier 3) and longer Suffix (Tier 4).
    for r in activeRules where r.kind == .domain || r.kind == .wildcard || r.kind == .exact {
      let bare = DomainNormalizer.stripWildcard(r.target)

      if r.action != .block {
        if let blk = blockExact[bare] {
          conflicts.append(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: blk.id,
              shadowedByTarget: blk.target,
              kind: .shadowedByBlock
            ))
          continue
        }
        if let blk = matchingSuffix(for: bare, in: blockSuffix) {
          conflicts.append(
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

      if r.kind == .domain || r.kind == .wildcard {
        if let ex = exactByTarget[bare], ex.action != r.action {
          conflicts.append(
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
        // Check if another suffix rule is strictly more specific with a different action
        // (recorded on the broader rule if someone expects it to cover everything).
        if let longer = suffixByTarget.first(where: { key, candidate in
          key != bare && key.hasSuffix("." + bare) && candidate.action != r.action
        })?.value {
          conflicts.append(
            RuleConflict(
              ruleID: r.id,
              target: r.target,
              shadowedByRuleID: longer.id,
              shadowedByTarget: longer.target,
              kind: .shadowedByLongerSuffix
            ))
        }
      }
    }

    return conflicts
  }

  private static func matchingSuffix(for host: String, in map: [String: RuleDTO]) -> RuleDTO? {
    if let hit = map[host] { return hit }
    var idx = host.firstIndex(of: ".")
    while let dot = idx {
      let suffix = String(host[host.index(after: dot)...])
      if let hit = map[suffix] { return hit }
      idx = host[host.index(after: dot)...].firstIndex(of: ".")
    }
    return nil
  }
}
