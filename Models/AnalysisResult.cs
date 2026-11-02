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

    public string Evidence { get; set; } = "";
}
