namespace MSIRiskAnalyzer;

// 기존 위험 판정과 독립적인 통합 위험 상태
public enum IntegratedRiskStatus
{
    NotAnalyzed,
    InsufficientEvidence,
    ReviewRequired,
    PotentialRisk,
    SupportedRisk,
    NoRiskIndicatorsObserved
}

// 통합 위험 분석의 수행 상태
public enum IntegratedRiskAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    NotApplicable,
    AccessRestricted,
    Invalid,
    Failed
}

// 개별 판정 조건의 증거 충족 상태
public enum IntegratedRiskEvidenceStatus
{
    NotEvaluated,
    Satisfied,
    NotSatisfied,
    InsufficientEvidence,
    AccessRestricted,
    Conflicting,
    NotApplicable,
    Invalid
}

// 전체 판정 근거의 충족 수준
public enum IntegratedRiskEvidenceLevel
{
    NotEvaluated,
    Insufficient,
    Partial,
    Sufficient,
    Conflicting
}

// 실행 관측과 권한상승 확정 검증을 구분
public enum IntegratedRiskExecutionStatus
{
    NotEvaluated,
    NotObserved,
    HistoricalExecutionObserved,
    HistoricalSystemExecutionObserved,
    RelatedExecutionIndicators,
    AccessRestricted,
    Conflicting,
    InsufficientEvidence
}

// 통합 위험 판정에 사용하는 개별 조건
public enum IntegratedRiskEvidenceKind
{
    Unknown,
    StaticAnalysisAvailable,
    ExecutionModeValid,
    ElevatedExecutionCandidate,
    ExecutionConditionApplicable,
    TargetPathResolved,
    TargetIdentityLinked,
    StaticWritableIndicator,
    ParentDirectoryWritableIndicator,
    StandardUserContext,
    EffectiveWriteAccess,
    HistoricalExecution,
    HistoricalSystemExecution,
    PackageIdentity,
    CustomActionIdentity,
    ExecutionTargetCorrelation,
    ProcessCorrelation,
    EvidenceIntegrity,
    InstallRepairComparison,
    EvidenceConflict,
    SupplementalResourceAcl,
    MsiBinaryReference,
    MsiBinaryContent
}

// 증거가 수집된 분석 모듈
public enum IntegratedRiskEvidenceSource
{
    Unknown,
    MsiStaticAnalysis,
    CustomActionAnalysis,
    AclAnalysis,
    EffectiveAccess,
    WindowsToken,
    MsiLog,
    Sysmon,
    Canary,
    DynamicEvidence,
    EvidenceIntegrity,
    ExecutionComparison,
    PackageComparison
}
