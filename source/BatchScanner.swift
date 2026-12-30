import Foundation

struct BatchRuleDiff: Equatable, Sendable {
  let ruleID: String
  let target: String
  /// Newly discovered hosts not yet covered by existing rules.
  let newCandidates: [DomainClassification]
  /// Existing linked/covered dependencies confirmed during this scan.
  let existingMatched: [String]
  /// Previously linked child targets NOT observed during this scan. Kept by default (never auto-deleted).
  let unseenKept: [String]
}

struct BatchScanItemResult: Sendable {
  let ruleID: String
  let target: String
  let diff: BatchRuleDiff?
  let wafSuspected: Bool
  let wafReason: String?
  let errorMessage: String?
}

enum BatchScanner {
  static let maxConcurrency = 2
  static let maxBatchSize = 50
  static let minJitterMs: UInt64 = 300
  static let maxJitterMs: UInt64 = 500

  /// Builds a 3-way diff for a single rule given newly discovered hosts and the current rule list.
  /// Unseen previously-linked children are always placed in `unseenKept` and never auto-deleted.
  static func buildDiff(
    for rule: RuleDTO,
    discoveredHosts: [String],
    allRules: [RuleDTO]
  ) -> BatchRuleDiff {
    let parentBare = DomainNormalizer.stripWildcard(rule.target)
    let dismissed = Set(rule.dismissedDependencies.map { DomainNormalizer.stripWildcard($0) })
    let linkedChildren = RuleCompiler.directChildren(of: rule.id, in: allRules)

    var discoveredSuggestedTargets = Set<String>()
    var newCandidates: [DomainClassification] = []
    var seenNew = Set<String>()
    var existingMatched: [String] = []
    var seenMatched = Set<String>()

    for raw in discoveredHosts {
      let bare = DomainNormalizer.stripWildcard(raw)
      guard !bare.isEmpty, !dismissed.contains(bare) else { continue }
      // Ignore the parent itself or subdomains already covered by the parent rule.
      if bare == parentBare || (rule.kind == .domain && bare.hasSuffix("." + parentBare)) {
        continue
      }

      let cls = DomainClassifier.classify(bare, parentHost: parentBare)
      let suggested = cls.suggestedTarget
      discoveredSuggestedTargets.insert(bare)
      discoveredSuggestedTargets.insert(suggested)

      if DomainClassifier.isCoveredBy(host: bare, rules: allRules, action: rule.action)
        || DomainClassifier.isCoveredBy(host: suggested, rules: allRules, action: rule.action)
      {
        if seenMatched.insert(suggested).inserted {
          existingMatched.append(suggested)
        }
      } else if seenNew.insert(suggested).inserted {
        newCandidates.append(cls)
      }
    }

    var unseenKept: [String] = []
    for child in linkedChildren {
      let childBare = DomainNormalizer.stripWildcard(child.target)
      let wasSeen = discoveredSuggestedTargets.contains { host in
        host == childBare || host.hasSuffix("." + childBare)
      }
      if !wasSeen {
        unseenKept.append(child.target)
      }
    }

    return BatchRuleDiff(
      ruleID: rule.id,
      target: rule.target,
      newCandidates: newCandidates,
      existingMatched: existingMatched,
      unseenKept: unseenKept
    )
  }

  /// Scans up to `maxBatchSize` (50) rules over the active route ONLY (never direct probe).
  /// Limits concurrency to `maxConcurrency` (2) with 300-500ms jitter between scans.
  static func scanBatch(
    rules: [RuleDTO],
    allRules: [RuleDTO],
    scanHandler: @escaping @Sendable (RuleDTO) async throws -> StaticScanResult = { rule in
      let url = rule.sourceURL ?? "https://\(DomainNormalizer.stripWildcard(rule.target))/"
      return try await StaticScanner.scanActiveRoute(url: url, parentHost: DomainNormalizer.stripWildcard(rule.target))
    }
  ) async -> [BatchScanItemResult] {
    let batch = Array(rules.prefix(maxBatchSize))
    guard !batch.isEmpty else { return [] }

    var results: [BatchScanItemResult] = []
    results.reserveCapacity(batch.count)

    var nextIndex = 0
    await withTaskGroup(of: BatchScanItemResult.self) { group in
      let initial = min(maxConcurrency, batch.count)
      for _ in 0..<initial {
        let rule = batch[nextIndex]
        nextIndex += 1
        group.addTask {
          await Self.runOne(rule: rule, allRules: allRules, scanHandler: scanHandler)
        }
      }

      while let item = await group.next() {
        results.append(item)
        if nextIndex < batch.count {
          let rule = batch[nextIndex]
          nextIndex += 1
          group.addTask {
            let jitterMs = UInt64.random(in: minJitterMs...maxJitterMs)
            try? await Task.sleep(nanoseconds: jitterMs * 1_000_000)
            return await Self.runOne(rule: rule, allRules: allRules, scanHandler: scanHandler)
          }
        }
      }
    }

    return results
  }

  private static func runOne(
    rule: RuleDTO,
    allRules: [RuleDTO],
    scanHandler: @escaping @Sendable (RuleDTO) async throws -> StaticScanResult
  ) async -> BatchScanItemResult {
    let targetBare = DomainNormalizer.stripWildcard(rule.target)
    if URLSanitizer.isDisallowedScanHost(targetBare) {
      return BatchScanItemResult(
        ruleID: rule.id,
        target: rule.target,
        diff: nil,
        wafSuspected: false,
        wafReason: nil,
        errorMessage: "Disallowed scan host: \(targetBare)"
      )
    }
    if let sourceURL = rule.sourceURL, !URLSanitizer.isSafePublicURL(sourceURL) {
      return BatchScanItemResult(
        ruleID: rule.id,
        target: rule.target,
        diff: nil,
        wafSuspected: false,
        wafReason: nil,
        errorMessage: "Disallowed source URL host"
      )
    }
    do {
      let res = try await scanHandler(rule)
      let diff = buildDiff(for: rule, discoveredHosts: res.extractedHosts, allRules: allRules)
      return BatchScanItemResult(
        ruleID: rule.id,
        target: rule.target,
        diff: diff,
        wafSuspected: res.wafSuspected,
        wafReason: res.wafReason,
        errorMessage: nil
      )
    } catch {
      return BatchScanItemResult(
        ruleID: rule.id,
        target: rule.target,
        diff: nil,
        wafSuspected: false,
        wafReason: nil,
        errorMessage: error.localizedDescription
      )
    }
  }
}
