using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 보안 토큰 분석 수행 상태
public enum WindowsTokenAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    Failed
}

// Windows 보안 토큰 유형
public enum WindowsTokenKind
{
    Unknown = 0,
    Primary = 1,
    Impersonation = 2
}

// UAC 권한 상승 토큰 유형
public enum WindowsTokenElevationKind
{
    Unknown = 0,
    Default = 1,
    Full = 2,
    Limited = 3
}

// 보안 토큰 무결성 수준
public enum WindowsIntegrityKind
{
    Unknown,
    Untrusted,
    Low,
    Medium,
    MediumPlus,
    High,
    System,
    Protected
}

// 현재 실행 보안 컨텍스트 분류
public enum WindowsSecurityContextKind
{
    Unknown,
    StandardUserCandidate,
    Administrator,
    ElevatedAdministrator,
    FilteredAdministrator,
    System,
    OtherElevatedContext,
    ImpersonationContext,
    ServiceAccount,
    OtherContext
}

// 현재 사용자 보안 토큰 분석 결과
public sealed class WindowsTokenResult
{
    public WindowsTokenAnalysisStatus Status { get; set; }
        = WindowsTokenAnalysisStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public string CurrentUser { get; set; } = "";

    public string UserSid { get; set; } = "";

    public bool? IsAdministrator { get; set; }

    public bool? IsSystem { get; set; }

    public bool? IsElevated { get; set; }

    public WindowsTokenKind TokenKind { get; set; }
        = WindowsTokenKind.Unknown;

    public WindowsTokenElevationKind ElevationKind { get; set; }
        = WindowsTokenElevationKind.Unknown;

    public WindowsIntegrityKind IntegrityKind { get; set; }
        = WindowsIntegrityKind.Unknown;

    public string IntegritySid { get; set; } = "";

    public uint? IntegrityRid { get; set; }

    public WindowsSecurityContextKind ContextKind { get; set; }
        = WindowsSecurityContextKind.Unknown;

    public bool IdentityVerified { get; set; }

    public bool TokenTypeVerified { get; set; }

    public bool ElevationVerified { get; set; }

    public bool ElevationTypeVerified { get; set; }

    public bool IntegrityVerified { get; set; }

    // 일반 사용자 검증 후보이며 실제 계정 유형 확정과 구분
    public bool IsStandardUserCandidate { get; set; }

    public bool StandardUserAccountVerified { get; set; }

    public bool GroupMembershipVerified { get; set; }

    public bool EffectiveAccessVerified { get; set; }

    public bool TokenModified { get; set; }

    public List<string> Errors { get; } = new();

    public List<string> Limitations { get; } = new();
}
