using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 권한 중첩 분석 상태
public enum AclConflictAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    Invalid,
    Failed
}

// 허용 및 제한 근거의 SID 관계
public enum AclConflictKind
{
    SameSid,
    DifferentSid
}

// 개별 권한의 허용 및 제한 중첩 근거
public sealed class AclConflictEvidence
{
    public AclPermissionKind Permission { get; set; }

    public AclConflictKind Kind { get; set; }

    public string AllowSid { get; set; } = "";

    public string DenySid { get; set; } = "";

    public AclPrincipalKind AllowPrincipalKind { get; set; }

    public AclPrincipalKind DenyPrincipalKind { get; set; }

    public uint OverlappingMask { get; set; }

    public bool AllowIsInherited { get; set; }

    public bool DenyIsInherited { get; set; }

    public bool RuntimeTokenVerificationRequired { get; set; }
        = true;

    public bool EffectiveAccessVerified { get; set; }
}

// 전체 객체의 권한 중첩 분석 결과
public sealed class AclConflictResult
{
    public string TargetPath { get; set; } = "";

    public AclObjectKind ObjectKind { get; set; }

    public AclConflictAnalysisStatus Status { get; set; }
        = AclConflictAnalysisStatus.NotAnalyzed;

    public AclPermissionAnalysisStatus SourceStatus { get; set; }
        = AclPermissionAnalysisStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public List<AclConflictEvidence> Conflicts { get; }
        = new();

    public List<string> Limitations { get; }
        = new();

    public int TotalRuleCount { get; set; }

    public int ApplicableAllowCount { get; set; }

    public int ApplicableDenyCount { get; set; }

    public int ExcludedRuleCount { get; set; }

    public int InvalidRuleCount { get; set; }

    public int AnalyzedPermissionCount { get; set; }

    public int SameSidConflictCount { get; set; }

    public int DifferentSidConflictCount { get; set; }

    public int ConflictingPermissionCount { get; set; }

    public bool AnalysisLimitReached { get; set; }

    public bool RuntimeTokenVerificationRequired { get; set; }
        = true;

    public bool EffectiveAccessVerified { get; set; }

    public bool FileContentModified { get; set; }
}
