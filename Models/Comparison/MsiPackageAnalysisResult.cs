using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 개별 MSI 패키지의 분석 상태
public enum MsiPackageAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    InvalidInput,
    DuplicateInput,
    NotFound,
    AccessRestricted,
    InvalidPackage,
    PackageChanged,
    InsufficientEvidence,
    Failed
}

// MSI 테이블 및 세부 분석 결과의 수집 상태
public enum MsiPackageCollectionStatus
{
    NotCollected,
    Available,
    TableAbsent,
    Partial,
    AccessRestricted,
    Unsupported,
    Failed
}

// 개별 테이블의 수집 결과
public sealed class MsiPackageTableResult<T>
{
    public string TableName
        { get; internal set; } = "";

    public MsiPackageCollectionStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public List<T> Records
        { get; } = new();

    public int RecordCount => Records.Count;

    // 수집되지 않은 상태와 빈 테이블을 구분
    public bool CollectionComplete =>
        Status == MsiPackageCollectionStatus.Available ||
        Status == MsiPackageCollectionStatus.TableAbsent;
}

// 개별 CustomAction의 분석 결과 연결
public sealed class MsiPackageActionResult
{
    public CustomActionInfo? Action
        { get; internal set; }

    public CustomActionTargetInfo? TargetAnalysis
        { get; internal set; }

    public AnalysisResult? RiskAnalysis
        { get; internal set; }

    public MsiPackageCollectionStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public bool RiskAnalysisAvailable =>
        RiskAnalysis is not null;

    public bool ElevatedCandidateObserved =>
        RiskAnalysis?.IsElevatedCandidate == true;

    public bool PotentialRiskObserved =>
        RiskAnalysis?.Risk == RiskStatus.Potential;

    public bool ReviewRequiredObserved =>
        RiskAnalysis?.Risk == RiskStatus.ReviewRequired;

    public bool WritableIndicatorObserved =>
        RiskAnalysis?.Acl == AclStatus.Detected;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;
}

// 개별 MSI 패키지의 통합 분석 결과
public sealed class MsiPackageAnalysisResult
{
    public Guid PackageAnalysisId
        { get; } = Guid.NewGuid();

    public DateTimeOffset StartedUtc
        { get; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? CompletedUtc
        { get; internal set; }

    public MsiPackageAnalysisStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public string RequestedPath
        { get; internal set; } = "";

    public string MsiPath
        { get; internal set; } = "";

    // MSI 제품 식별 정보
    public string ProductName
        { get; internal set; } = "";

    public string ProductVersion
        { get; internal set; } = "";

    public Guid? ProductCode
        { get; internal set; }

    public Guid? UpgradeCode
        { get; internal set; }

    public MsiPackageCollectionStatus IdentityStatus
        { get; internal set; }

    public bool DatabaseOpened
        { get; internal set; }

    // 분석 환경 및 권한 정보
    public string AnalysisComputer
        { get; internal set; } = "";

    public string AnalysisUser
        { get; internal set; } = "";

    public bool? IsAdministrator
        { get; internal set; }

    // 기존 증거 해시 분석 결과 재사용
    public EvidenceFileHashResult? InitialHash
        { get; internal set; }

    public EvidenceFileHashResult? FinalHash
        { get; internal set; }

    // Property 정보는 상세 경로 해석에만 활용
    // 민감한 속성값은 비교 보고서에 직접 출력하지 않음
    public MsiPackageTableResult<MsiPropertyInfo> Properties
        { get; } = new() { TableName = "Property" };

    public bool AclAnalysisRequested
        { get; internal set; }

    public int DetailedPathAnalysisCount =>
        ActionResults.Count(x =>
            x.TargetAnalysis?.PathAnalysis is not null);

    // MSI 구조 분석 결과
    public MsiPackageTableResult<MsiDirectoryInfo> Directories
        { get; } = new() { TableName = "Directory" };

    public MsiPackageTableResult<MsiComponentInfo> Components
        { get; } = new() { TableName = "Component" };

    public MsiPackageTableResult<MsiFileInfo> Files
        { get; } = new() { TableName = "File" };

    public MsiPackageTableResult<CustomActionInfo> CustomActions
        { get; } = new() { TableName = "CustomAction" };

    // CustomAction별 기존 위험 분석 결과
    public List<MsiPackageActionResult> ActionResults
        { get; } = new();

    public MsiPackageCollectionStatus ActionAnalysisStatus
        { get; internal set; }

    public List<string> Warnings
        { get; } = new();

    public List<string> Limitations
        { get; } = new();

    // 분석 전후 패키지 해시 일치 여부
    public bool PackageHashesMatched =>
        InitialHash?.HashCollected == true &&
        FinalHash?.HashCollected == true &&
        string.Equals(
            InitialHash.Sha256,
            FinalHash.Sha256,
            StringComparison.OrdinalIgnoreCase);

    public bool PackageContentChanged =>
        InitialHash?.HashCollected == true &&
        FinalHash?.HashCollected == true &&
        !PackageHashesMatched;

    public bool ProductCodeAvailable =>
        ProductCode.HasValue &&
        ProductCode.Value != Guid.Empty;

    public bool UpgradeCodeAvailable =>
        UpgradeCode.HasValue &&
        UpgradeCode.Value != Guid.Empty;

    public bool StructureCollectionComplete =>
        Directories.CollectionComplete &&
        Components.CollectionComplete &&
        Files.CollectionComplete &&
        CustomActions.CollectionComplete;

    // 관측된 위험 지표 개수만 집계
    // 개수만으로 패키지 전체의 위험 등급을 결정하지 않음
    public int CustomActionCount =>
        CustomActions.RecordCount;

    public int ActionAnalysisCount =>
        ActionResults.Count;

    public int RiskAnalysisAvailableCount =>
        ActionResults.Count(x => x.RiskAnalysisAvailable);

    public int ElevatedCandidateCount =>
        ActionResults.Count(x => x.ElevatedCandidateObserved);

    public int PotentialRiskCount =>
        ActionResults.Count(x => x.PotentialRiskObserved);

    public int ReviewRequiredCount =>
        ActionResults.Count(x => x.ReviewRequiredObserved);

    public int WritableIndicatorCount =>
        ActionResults.Count(x => x.WritableIndicatorObserved);

    // 정적 관측 결과와 실제 실행 검증을 구분
    public bool PackageIdentityVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool RuntimeExecutionVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;

    public bool FileContentModified => false;
}
