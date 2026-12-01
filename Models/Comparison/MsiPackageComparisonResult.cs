using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 패키지 간 관측된 식별 관계
public enum MsiPackageIdentityRelation
{
    NotCompared,
    MatchingContentHashes,
    SameProductCodeDifferentContent,
    SameUpgradeCodeDifferentProductCode,
    DifferentProductCodes,
    ConflictingIndicators,
    InsufficientEvidence
}

// 개별 비교 항목의 상태
public enum MsiPackageComparisonItemStatus
{
    NotCompared,
    Match,
    DifferenceObserved,
    LeftOnly,
    RightOnly,
    Unavailable,
    NotApplicable,
    Ambiguous
}

// 패키지 비교 분석의 전체 상태
public enum MsiPackageComparisonStatus
{
    NotCompared,
    ObservationsMatched,
    DifferencesObserved,
    Partial,
    InsufficientEvidence,
    InvalidInput,
    Failed
}

// 비교 대상의 분류
public enum MsiPackageComparisonCategory
{
    Identity,
    PackageHash,
    Directory,
    Component,
    File,
    CustomAction,
    ExecutionAttributes,
    Acl,
    RiskIndicator,
    AnalysisCoverage
}

// 개별 관측 항목의 비교 결과
public sealed class MsiPackageComparisonItem
{
    public MsiPackageComparisonCategory Category
        { get; internal set; }

    public string Key
        { get; internal set; } = "";

    public string Name
        { get; internal set; } = "";

    public string LeftValue
        { get; internal set; } = "";

    public string RightValue
        { get; internal set; } = "";

    public MsiPackageComparisonItemStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public bool IsDifference =>
        Status == MsiPackageComparisonItemStatus.DifferenceObserved ||
        Status == MsiPackageComparisonItemStatus.LeftOnly ||
        Status == MsiPackageComparisonItemStatus.RightOnly;

    public bool IsUnavailable =>
        Status == MsiPackageComparisonItemStatus.Unavailable ||
        Status == MsiPackageComparisonItemStatus.Ambiguous ||
        Status == MsiPackageComparisonItemStatus.NotCompared;
}

// 두 MSI 패키지의 비교 결과
public sealed class MsiPackageComparisonResult
{
    public Guid ComparisonId
        { get; } = Guid.NewGuid();

    public DateTimeOffset StartedUtc
        { get; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? CompletedUtc
        { get; internal set; }

    public Guid LeftPackageAnalysisId
        { get; internal set; }

    public Guid RightPackageAnalysisId
        { get; internal set; }

    public string LeftPackagePath
        { get; internal set; } = "";

    public string RightPackagePath
        { get; internal set; } = "";

    public MsiPackageComparisonStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public MsiPackageIdentityRelation IdentityRelation
        { get; internal set; }

    public string IdentityReason
        { get; internal set; } = "";

    // 실제 확보된 관측값에 대해서만 일치 여부 기록
    public bool? ContentHashesMatched
        { get; internal set; }

    public bool? ProductCodesMatched
        { get; internal set; }

    public bool? UpgradeCodesMatched
        { get; internal set; }

    public bool? ProductVersionsMatched
        { get; internal set; }

    // 환경 차이로 인한 ACL 비교 오판 방지
    public bool? AnalysisContextsMatched
        { get; internal set; }

    public List<MsiPackageComparisonItem> Items
        { get; } = new();

    public List<string> Warnings
        { get; } = new();

    public List<string> Limitations
        { get; } = new();

    // 비교 항목 제한으로 일부 관측값이 생략되었는지 기록
    public bool ComparisonLimitReached
        { get; internal set; }

    public int ComparisonCount => Items.Count;

    // 분석 범위 차이와 실제 관측값 차이를 분리
    public int CoverageDifferenceCount =>
        Items.Count(x =>
            x.Category ==
                MsiPackageComparisonCategory.AnalysisCoverage &&
            x.IsDifference);

    public int ObservationDifferenceCount =>
        Items.Count(x =>
            x.Category !=
                MsiPackageComparisonCategory.AnalysisCoverage &&
            x.IsDifference);

    public int CustomActionDifferenceCount =>
        Items.Count(x =>
            x.Category ==
                MsiPackageComparisonCategory.CustomAction &&
            x.IsDifference);

    public int ExecutionAttributeDifferenceCount =>
        Items.Count(x =>
            x.Category ==
                MsiPackageComparisonCategory.ExecutionAttributes &&
            x.IsDifference);

    public int AclDifferenceCount =>
        Items.Count(x =>
            x.Category ==
                MsiPackageComparisonCategory.Acl &&
            x.IsDifference);

    public int RiskIndicatorDifferenceCount =>
        Items.Count(x =>
            x.Category ==
                MsiPackageComparisonCategory.RiskIndicator &&
            x.IsDifference);

    public int MatchCount =>
        Items.Count(x =>
            x.Status == MsiPackageComparisonItemStatus.Match);

    public int DifferenceCount =>
        Items.Count(x => x.IsDifference);

    public int UnavailableCount =>
        Items.Count(x => x.IsUnavailable);

    public int NotApplicableCount =>
        Items.Count(x =>
            x.Status == MsiPackageComparisonItemStatus.NotApplicable);

    public bool DifferencesObserved =>
        DifferenceCount > 0;

    public bool ObservationComparisonPerformed =>
        MatchCount + DifferenceCount > 0;

    // 관측값의 차이가 실제 취약성 차이를 증명하지 않음
    public bool PackageIdentityVerified => false;

    public bool ProductRelationshipVerified => false;

    public bool ActualRiskDifferenceVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;

    public bool FileContentModified => false;
}
