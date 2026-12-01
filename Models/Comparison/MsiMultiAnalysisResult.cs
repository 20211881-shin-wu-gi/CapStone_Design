using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 다중 MSI 분석 세션 상태
public enum MsiMultiAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    InsufficientEvidence,
    InvalidInput,
    Cancelled,
    Failed
}

// 다중 MSI 분석의 비교 방식
public enum MsiMultiComparisonMode
{
    Baseline,
    Pairwise
}

// 다중 MSI 분석 설정
public sealed class MsiMultiAnalysisOptions
{
    // 과도한 패키지 및 비교 결과 생성을 방지
    public const int DefaultMaxPackages = 10;

    public const int AbsoluteMaxPackages = 20;

    public const int DefaultMaxComparisonItemsPerPair = 10000;

    public const int AbsoluteMaxComparisonItemsPerPair = 50000;

    public int MaxPackages
        { get; set; } = DefaultMaxPackages;

    public int MaxComparisonItemsPerPair
        { get; set; } = DefaultMaxComparisonItemsPerPair;

    // 첫 번째 유효 입력을 기준 패키지로 사용
    public MsiMultiComparisonMode ComparisonMode
        { get; set; } = MsiMultiComparisonMode.Baseline;

    // 기존 ACL 분석 수행 여부
    public bool IncludeAclAnalysis
        { get; set; } = true;
}

// 전체 다중 MSI 분석 세션 결과
public sealed class MsiMultiAnalysisResult
{
    public Guid AnalysisId
        { get; } = Guid.NewGuid();

    public DateTimeOffset StartedUtc
        { get; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? CompletedUtc
        { get; internal set; }

    public MsiMultiAnalysisStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public MsiMultiComparisonMode ComparisonMode
        { get; internal set; }

    public Guid? BaselinePackageAnalysisId
        { get; internal set; }

    public int RequestedPackageCount
        { get; internal set; }

    public int InvalidInputCount
        { get; internal set; }

    public int DuplicateInputCount
        { get; internal set; }

    public int SkippedInputCount
        { get; internal set; }

    public bool PackageLimitReached
        { get; internal set; }

    public bool ComparisonLimitReached
        { get; internal set; }

    public bool AclAnalysisRequested
        { get; internal set; }

    // 각 패키지의 분석 결과를 독립적으로 관리
    public List<MsiPackageAnalysisResult> Packages
        { get; } = new();

    public List<MsiPackageComparisonResult> Comparisons
        { get; } = new();

    public List<string> Warnings
        { get; } = new();

    public List<string> Limitations
        { get; } = new();

    public int PackageResultCount =>
        Packages.Count;

    public int CompletedPackageCount =>
        Packages.Count(x =>
            x.Status == MsiPackageAnalysisStatus.Completed);

    public int PartialPackageCount =>
        Packages.Count(x =>
            x.Status == MsiPackageAnalysisStatus.Partial);

    public int AccessRestrictedPackageCount =>
        Packages.Count(x =>
            x.Status == MsiPackageAnalysisStatus.AccessRestricted);

    public int FailedPackageCount =>
        Packages.Count(x =>
            x.Status == MsiPackageAnalysisStatus.Failed ||
            x.Status == MsiPackageAnalysisStatus.InvalidPackage);

    public int PackageChangedCount =>
        Packages.Count(x =>
            x.Status == MsiPackageAnalysisStatus.PackageChanged);

    public int ComparisonPairCount =>
        Comparisons.Count;

    public int TotalComparisonItemCount =>
        Comparisons.Sum(x => x.ComparisonCount);

    public int TotalMatchCount =>
        Comparisons.Sum(x => x.MatchCount);

    public int TotalDifferenceCount =>
        Comparisons.Sum(x => x.DifferenceCount);

    public int TotalUnavailableCount =>
        Comparisons.Sum(x => x.UnavailableCount);

    public int TotalNotApplicableCount =>
        Comparisons.Sum(x => x.NotApplicableCount);

    // 다중 패키지 비교는 기존 위험 판정을 변경하지 않음
    public bool RiskRankingVerified => false;

    public bool ActualRiskDifferenceVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;

    public bool FileContentModified => false;
}
