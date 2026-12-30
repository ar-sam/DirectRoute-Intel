import Foundation

struct RuleGraphValidationResult: Sendable {
  let rules: [RuleDTO]
  let strippedDanglingEdges: Int
  let strippedSelfEdges: Int
  let brokenCycles: Int
  let truncatedCount: Int
}

enum RuleGraphValidator {
  /// Validates and canonicalizes a v6 rule graph:
  /// - Canonicalizes targets (preserving `.exact`) and enforces `AppConstants.maxRules`
  /// - Strips self-edges and dangling `parentRuleIDs`
  /// - Deduplicates `parentRuleIDs`
  /// - Breaks any cycles deterministically using 3-color DFS
  static func validate(_ input: [RuleDTO], maxRules: Int = AppConstants.maxRules) -> RuleGraphValidationResult {
    var rules: [RuleDTO] = []
    rules.reserveCapacity(min(input.count, maxRules))

    var truncatedCount = 0
    for rule in input {
      if rules.count >= maxRules {
        truncatedCount += 1
        continue
      }
      var r = rule
      if let parsed = RuleTargetNormalizer.parse(r.target, preserveExact: r.kind == .exact) {
        r.target = parsed.target
        if r.kind != .exact {
          r.kind = parsed.kind
        }
      }
      rules.append(r)
    }

    // Build lookup of known rule UUIDs (case-insensitive via UUID equality).
    var idToIndex: [UUID: Int] = [:]
    idToIndex.reserveCapacity(rules.count)
    for (idx, r) in rules.enumerated() {
      if let uuid = UUID(uuidString: r.id) {
        idToIndex[uuid] = idx
      }
    }

    var strippedDangling = 0
    var strippedSelf = 0

    // Strip self-edges, dangling parent references, and duplicates.
    for i in rules.indices {
      let selfUUID = UUID(uuidString: rules[i].id)
      var seen = Set<UUID>()
      var cleanedParents: [UUID] = []
      var strippedForRule = 0
      for pid in rules[i].parentRuleIDs {
        if let selfUUID, pid == selfUUID {
          strippedSelf += 1
          strippedForRule += 1
          continue
        }
        guard idToIndex[pid] != nil else {
          strippedDangling += 1
          strippedForRule += 1
          continue
        }
        if seen.insert(pid).inserted {
          cleanedParents.append(pid)
        }
      }
      rules[i].parentRuleIDs = cleanedParents
      // Safe invariant: never silently auto-enable an unpinned child orphaned by stripping dangling/self edges.
      if strippedForRule > 0 && !rules[i].independentlyPinned && cleanedParents.isEmpty {
        rules[i].enabled = false
      }
    }

    // Break cycles in the parent -> child graph (edge: child -> parent for dependency traversal).
    // 0 = unvisited, 1 = visiting (on stack), 2 = done.
    var color = [UInt8](repeating: 0, count: rules.count)
    var brokenCycles = 0

    func dfs(_ nodeIdx: Int) {
      color[nodeIdx] = 1
      var keptParents: [UUID] = []
      keptParents.reserveCapacity(rules[nodeIdx].parentRuleIDs.count)

      for pid in rules[nodeIdx].parentRuleIDs {
        guard let parentIdx = idToIndex[pid] else {
          strippedDangling += 1
          continue
        }
        if color[parentIdx] == 1 {
          // Back-edge forms a cycle; drop it.
          brokenCycles += 1
          continue
        }
        if color[parentIdx] == 0 {
          dfs(parentIdx)
        }
        keptParents.append(pid)
      }

      rules[nodeIdx].parentRuleIDs = keptParents
      color[nodeIdx] = 2
    }

    for i in rules.indices where color[i] == 0 {
      dfs(i)
    }

    return RuleGraphValidationResult(
      rules: rules,
      strippedDanglingEdges: strippedDangling,
      strippedSelfEdges: strippedSelf,
      brokenCycles: brokenCycles,
      truncatedCount: truncatedCount
    )
  }
}
