namespace MSIRiskAnalyzer;

// 개별 CustomAction의 기존 결과와 신규 통합 판정 저장
public sealed class IntegratedRiskActionResult
{
    public string ActionAnalysisId { get; init; }
        = Guid.NewGuid().ToString("N");

    // MSI 및 CustomAction 식별 정보
    public string MsiPath { get; init; } = "";

    public string ProductCode { get; init; } = "";

    public string ActionName { get; init; } = "";

    public int ActionType { get; init; }

    // 기존 판정 결과를 별도로 보존
    public RiskStatus LegacyRisk { get; init; }
        = RiskStatus.Unknown;

    public RiskStatus LegacyAclBasedRisk { get; init; }
        = RiskStatus.Unknown;

    public AclStatus LegacyAcl { get; init; }
        = AclStatus.Unknown;

    public VerificationStatus LegacyVerification { get; init; }
        = VerificationStatus.NotVerified;

    public ActionAnalysisStatus LegacyAnalysisStatus { get; init; }
        = ActionAnalysisStatus.NotAnalyzed;

    // 정적 분석 수행 완료 여부
    public bool StaticAnalysisCompleted { get; internal set; }

    // 신규 통합 위험 판정
    public IntegratedRiskAnalysisStatus AnalysisStatus
        { get; internal set; }
        = IntegratedRiskAnalysisStatus.NotAnalyzed;

    public IntegratedRiskStatus Risk
        { get; internal set; }
        = IntegratedRiskStatus.NotAnalyzed;

    public IntegratedRiskEvidenceLevel EvidenceLevel
        { get; internal set; }
        = IntegratedRiskEvidenceLevel.NotEvaluated;

    public IntegratedRiskExecutionStatus ExecutionStatus
        { get; internal set; }
        = IntegratedRiskExecutionStatus.NotEvaluated;

    public string Reason { get; internal set; } = "";

    // 실제 적용된 판정 규칙 식별자
    public string AppliedRuleId { get; internal set; } = "";

    // 정적 실행 속성과 실제 실행 증거를 구분
    public bool IsExecutionModeValid { get; init; }

    public bool IsElevatedCandidate { get; init; }

    // 분석된 대상 및 증거의 범위
    public List<IntegratedRiskEvidence> Evidence { get; } = new();

    public List<string> Limitations { get; } = new();

    public List<string> RecommendedChecks { get; } = new();

    public int EvidenceCount => Evidence.Count;

    public int SatisfiedEvidenceCount =>
        Evidence.Count(x =>
            x.Status == IntegratedRiskEvidenceStatus.Satisfied);

    public int RequiredEvidenceCount =>
        Evidence.Count(x => x.IsRequired);

    public int UnsatisfiedRequiredEvidenceCount =>
        Evidence.Count(x =>
            x.IsRequired &&
            x.Status != IntegratedRiskEvidenceStatus.Satisfied);

    public int InsufficientEvidenceCount =>
        Evidence.Count(x =>
            x.Status == IntegratedRiskEvidenceStatus.InsufficientEvidence ||
            x.Status == IntegratedRiskEvidenceStatus.NotEvaluated);

    public int AccessRestrictedEvidenceCount =>
        Evidence.Count(x =>
            x.Status == IntegratedRiskEvidenceStatus.AccessRestricted);

    public int ConflictingEvidenceCount =>
        Evidence.Count(x =>
            x.Status == IntegratedRiskEvidenceStatus.Conflicting);

    public int InvalidEvidenceCount =>
        Evidence.Count(x =>
            x.Status == IntegratedRiskEvidenceStatus.Invalid);

    // 빈 증거 목록을 충족 완료로 판단하지 않음
    public bool AllRequiredConditionsSatisfied =>
        RequiredEvidenceCount > 0 &&
        UnsatisfiedRequiredEvidenceCount == 0 &&
        ConflictingEvidenceCount == 0 &&
        InvalidEvidenceCount == 0;

    // 위험 조건이 확인되어도 실제 악용 성공을 의미하지 않음
    public bool UnauthorizedPrivilegeEscalationVerified => false;

    public bool ExecutionSessionVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    // 기존 위험 판정과 파일을 변경하지 않음
    public bool LegacyRiskVerdictChanged => false;

    public bool FileContentModified => false;
}
