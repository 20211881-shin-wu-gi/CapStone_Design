namespace MSIRiskAnalyzer;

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
    public string FilePath { get; set; } = "";
    public string ProductName { get; set; } = "";
    public string ProductVersion { get; set; } = "";

    public string ActionName { get; set; } = "";
    public int ActionType { get; set; }
    public string TargetPath { get; set; } = "";

    public RiskStatus Risk { get; set; } = RiskStatus.Unknown;
    public AclStatus Acl { get; set; } = AclStatus.Unknown;
    public VerificationStatus Verification { get; set; }
        = VerificationStatus.NotVerified;

    // ACL 기반 최초 위험 판정
    public RiskStatus AclBasedRisk { get; set; }
        = RiskStatus.Unknown;

    // 현재 실행 사용자 기준 파일 접근 검사 결과
    public EffectiveAccessResult? EffectiveAccess { get; set; }

    // ACL과 실제 접근 검사 결과의 비교 설명
    public string AccessAssessment { get; set; } = "";

    public string Evidence { get; set; } = "";
}
