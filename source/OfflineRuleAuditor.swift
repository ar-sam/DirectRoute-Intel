import Foundation

enum AuditFindingKind: String, Codable, CaseIterable, Sendable {
  case redundantSubdomain
  case legacyUnlinkedSibling
  case riskySharedInfraOrTracker
  case precedenceConflict
}

struct AuditFinding: Equatable, Identifiable, Sendable {
  var id: String { "\(kind.rawValue):\(ruleID):\(relatedRuleID ?? "")" }
  let kind: AuditFindingKind
  let ruleID: String
  let target: String
  let relatedRuleID: String?
  let relatedTarget: String?
  let messageKey: String
}

struct OfflineAuditReport: Equatable, Sendable {
  let scannedRuleCount: Int
  let findings: [AuditFinding]
  let conflicts: [RuleConflict]

  var redundantSubdomains: [AuditFinding] {
    findings.filter { $0.kind == .redundantSubdomain }
  }
  var legacyUnlinkedSiblings: [AuditFinding] {
    findings.filter { $0.kind == .legacyUnlinkedSibling }
  }
  var riskySharedInfraOrTrackers: [AuditFinding] {
    findings.filter { $0.kind == .riskySharedInfraOrTracker }
  }
  var precedenceConflicts: [AuditFinding] {
    findings.filter { $0.kind == .precedenceConflict }
  }
}

/// Performs a strictly zero-network offline audit over an existing rule list.
enum OfflineRuleAuditor {
  static func audit(_ rules: [RuleDTO]) -> OfflineAuditReport {
    var findings: [AuditFinding] = []
    let activeDomainRules = rules.filter { $0.enabled && $0.kind == .domain }

    // 1. Redundant subdomains covered by an enabled `.domain` rule with the same action.
    for rule in rules where rule.enabled && (rule.kind == .domain || rule.kind == .exact || rule.kind == .wildcard) {
      let bare = DomainNormalizer.stripWildcard(rule.target)
      if let covering = activeDomainRules.first(where: { other in
        other.id != rule.id
          && other.action == rule.action
          && bare != other.target
          && bare.hasSuffix("." + other.target)
      }) {
        findings.append(
          AuditFinding(
            kind: .redundantSubdomain,
            ruleID: rule.id,
            target: rule.target,
            relatedRuleID: covering.id,
            relatedTarget: covering.target,
            messageKey: "redundant_subdomain_covered_by_parent"
          ))
      }
    }

    // 2. Legacy unlinked sister-asset pairs (e.g. `rtl-theme.com` and `rtlcdn.com` with no parent edge).
    for rule in rules where rule.kind == .domain || rule.kind == .exact {
      let regA = PSLResolver.registrableDomain(of: rule.target) ?? rule.target
      guard let sisters = DomainClassifier.dedicatedSisterMap[regA] else { continue }
      for other in rules where other.id != rule.id && (other.kind == .domain || other.kind == .exact) {
        let regB = PSLResolver.registrableDomain(of: other.target) ?? other.target
        guard sisters.contains(regB) else { continue }
        // Canonical ordering to emit each unlinked pair once.
        guard rule.id < other.id else { continue }
        let uuidA = UUID(uuidString: rule.id)
        let uuidB = UUID(uuidString: other.id)
        let linked = (uuidA.map { other.parentRuleIDs.contains($0) } ?? false)
          || (uuidB.map { rule.parentRuleIDs.contains($0) } ?? false)
        if !linked {
          findings.append(
            AuditFinding(
              kind: .legacyUnlinkedSibling,
              ruleID: rule.id,
              target: rule.target,
              relatedRuleID: other.id,
              relatedTarget: other.target,
              messageKey: "legacy_unlinked_sister_asset"
            ))
        }
      }
    }

    // 3. Risky enabled `.direct` suffix rules targeting shared multi-tenant infra or excluded trackers/socials.
    //    Do NOT flag `.block` or `.vpn` rules.
    for rule in rules where rule.enabled && rule.action == .direct && (rule.kind == .domain || rule.kind == .wildcard) {
      let cls = DomainClassifier.classify(rule.target)
      if cls.tier == .sharedMultiTenantInfra || cls.tier == .excludedKeepOnVPN {
        findings.append(
          AuditFinding(
            kind: .riskySharedInfraOrTracker,
            ruleID: rule.id,
            target: rule.target,
            relatedRuleID: nil,
            relatedTarget: nil,
            messageKey: cls.reasonKey
          ))
      }
    }

    // 4. Precedence conflicts mirroring `policy.go`.
    let compiled = RuleCompiler.compile(rules)
    for conflict in compiled.conflicts {
      findings.append(
        AuditFinding(
          kind: .precedenceConflict,
          ruleID: conflict.ruleID,
          target: conflict.target,
          relatedRuleID: conflict.shadowedByRuleID,
          relatedTarget: conflict.shadowedByTarget,
          messageKey: conflict.kind.rawValue
        ))
    }

    return OfflineAuditReport(
      scannedRuleCount: rules.count,
      findings: findings,
      conflicts: compiled.conflicts
    )
  }
}
