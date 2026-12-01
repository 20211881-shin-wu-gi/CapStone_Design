using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// SID 기반 보안 주체 분류
public enum AclPrincipalKind
{
    Unknown,
    Everyone,
    AuthenticatedUsers,
    BuiltinUsers,
    Administrators,
    System,
    ServiceAccount,
    Other,
    Invalid
}

// 사용자 및 그룹별 분석 상태
public enum AclPrincipalAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    Invalid,
    Failed
}

// 개별 SID에 대한 ACE 집계 정보
public sealed class AclPrincipalEntry
{
    public string Sid { get; set; } = "";

    public string DisplayName { get; set; } = "";

    public AclPrincipalKind Kind { get; set; }
        = AclPrincipalKind.Unknown;

    public bool IsValidSid { get; set; }

    public bool IsBroadUserGroup { get; set; }

    public int RuleCount { get; set; }

    public int ApplicableRuleCount { get; set; }

    public int ExplicitAllowCount { get; set; }

    public int ExplicitDenyCount { get; set; }

    public int InheritedAllowCount { get; set; }

    public int InheritedDenyCount { get; set; }

    public int InheritOnlyCount { get; set; }

    public bool AccountTypeVerified { get; set; }

    public bool GroupMembershipVerified { get; set; }

    public bool EffectiveAccessVerified { get; set; }
}

// 전체 보안 주체 분석 결과
public sealed class AclPrincipalResult
{
    public string TargetPath { get; set; } = "";

    public AclObjectKind ObjectKind { get; set; }

    public AclPrincipalAnalysisStatus Status { get; set; }
        = AclPrincipalAnalysisStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public AclPermissionAnalysisStatus SourceStatus { get; set; }
        = AclPermissionAnalysisStatus.NotAnalyzed;

    public List<AclPrincipalEntry> Principals { get; }
        = new();

    public List<string> Limitations { get; }
        = new();

    public int TotalRuleCount { get; set; }

    public int PrincipalCount { get; set; }

    public int BroadUserGroupCount { get; set; }

    public int OtherPrincipalCount { get; set; }

    public int InvalidSidCount { get; set; }

    public int ApplicableAllowCount { get; set; }

    public int ApplicableDenyCount { get; set; }

    public int ExplicitDenyCount { get; set; }

    public int InheritedDenyCount { get; set; }

    public int InheritOnlyCount { get; set; }

    // 실제 계정 및 그룹 소속 확인과 구분
    public bool GroupMembershipVerified { get; set; }

    public bool EffectiveAccessVerified { get; set; }

    public bool RuntimeTokenVerificationRequired { get; set; }
        = true;

    public bool FileContentModified { get; set; }
}
