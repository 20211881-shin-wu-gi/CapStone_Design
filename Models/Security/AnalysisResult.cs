namespace MSIRiskAnalyzer;

// 개별 CustomAction의 분석 수행 상태
public enum ActionAnalysisStatus
{
    NotAnalyzed,
    Analyzed,
    NotApplicable,
    Unsupported,
    Unresolved,
    Invalid,
    Failed
}

public enum RiskStatus
{
    Unknown,
    ReviewRequired,
    Potential
}

public enum AclStatus
{
    Unknown,
    NotConfirmed,
    Detected
}

public enum VerificationStatus
{
    NotVerified,
    Verified,
    Blocked
}

public sealed class AnalysisResult
{
    // CustomAction Binary 정적 분석 결과
    public MsiBinaryReferenceResult? BinaryReference { get; set; }

    // 신규 CustomAction 통합 ACL 분석 결과
    public CustomActionAclAnalysisResult? DetailedAclResult
        { get; set; }

    // 기존 위험 판정과 신규 분석 근거의 연결 상태
    public bool DetailedAclAnalysisAttempted { get; set; }

    public bool DetailedAclEvidenceLinked { get; set; }

    public string DetailedAclLinkReason { get; set; } = "";

    // MSI 기본 정보
    public string FilePath { get; set; } = "";
    public string ProductName { get; set; } = "";
    public string ProductVersion { get; set; } = "";

    // CustomAction 기본 정보
    public string ActionName { get; set; } = "";
    public int ActionType { get; set; }
    public string TargetPath { get; set; } = "";

    // CustomAction 분류 정보
    public int BaseActionType { get; set; }

    public CustomActionKind ActionKind { get; set; }
        = CustomActionKind.Unknown;

    public string ActionDescription { get; set; } = "";

    // 실행 속성
    public bool IsDeferred { get; set; }
    public bool NoImpersonate { get; set; }

    // 설치 스크립트 실행 여부
    public bool IsInScript { get; set; }

    // CustomAction 실행 모드
    public CustomActionExecutionMode ExecutionMode { get; set; }

    // 실행 모드 설명
    public string ExecutionModeDescription { get; set; } = "";

    // 실행 모드 플래그 조합 유효성
    public bool IsExecutionModeValid { get; set; }

    // 고권한 실행 후보 여부
    public bool IsElevatedCandidate { get; set; }

    // 위험 분석 결과
    public RiskStatus Risk { get; set; }
        = RiskStatus.Unknown;

    public AclStatus Acl { get; set; }
        = AclStatus.Unknown;

    public VerificationStatus Verification { get; set; }
        = VerificationStatus.NotVerified;

    // ACL 기반 최초 위험 판정
    public RiskStatus AclBasedRisk { get; set; }
        = RiskStatus.Unknown;

    // 현재 실행 사용자 기준 접근 검사
    public EffectiveAccessResult? EffectiveAccess { get; set; }

    // 접근 검사 결과 설명
    public string AccessAssessment { get; set; } = "";

    // 분석 범위 및 한계
    public ActionAnalysisStatus AnalysisStatus { get; set; }
        = ActionAnalysisStatus.NotAnalyzed;

    public string AnalysisStatusReason { get; set; } = "";

    public bool PathAnalysisSupported { get; set; }

    // 기존 분석의 안전성 및 존재 확인을 통과한 파일 경로
    // 실제 MSI 실행 경로가 검증되었다는 의미는 아님
    public string LegacyValidatedFilePath { get; internal set; } = "";

    public string AnalysisLimitation { get; set; } = "";

    // 분석 증거
    public string Evidence { get; set; } = "";
}
