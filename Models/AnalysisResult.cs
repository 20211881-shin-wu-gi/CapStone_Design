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

    public string AnalysisLimitation { get; set; } = "";

    // 분석 증거
    public string Evidence { get; set; } = "";
}
