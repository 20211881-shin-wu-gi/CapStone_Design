using System.Collections.Generic;
using System.Linq;

namespace MSIRiskAnalyzer;

// 세부 접근 분석 수행 상태
public enum DetailedEffectiveAccessStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    StandardUserRequired,
    ContextUnverified,
    NotFound,
    Invalid,
    Unsupported,
    Failed
}

// 개별 권한의 확인 방법
public enum DetailedAccessEvidenceKind
{
    None,
    FileOpen,
    DirectoryEnumeration
}

// 개별 권한 분석 결과
public sealed class DetailedAccessPermissionResult
{
    public AclPermissionKind Permission { get; set; }

    public FileAccessStatus Status { get; set; }
        = FileAccessStatus.NotTested;

    public DetailedAccessEvidenceKind EvidenceKind { get; set; }
        = DetailedAccessEvidenceKind.None;

    public string Reason { get; set; } = "";

    public bool AccessAttempted { get; set; }

    public bool AccessVerified { get; set; }
}

// 세부 유효 접근 권한 분석 결과
public sealed class DetailedEffectiveAccessResult
{
    public string TargetPath { get; set; } = "";

    public AclObjectKind ObjectKind { get; set; }

    public DetailedEffectiveAccessStatus Status { get; set; }
        = DetailedEffectiveAccessStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public WindowsTokenResult? TokenResult { get; set; }

    public WindowsTokenGroupResult? GroupResult { get; set; }

    public bool ContextVerified { get; set; }

    public bool StandardUserCandidate { get; set; }

    public bool StandardUserAccountVerified { get; set; }

    public bool TargetValidated { get; set; }

    public bool FileContentModified { get; set; }

    public bool FileCreated { get; set; }

    public bool DirectoryCreated { get; set; }

    public bool ObjectDeleted { get; set; }

    public bool ObjectReplaced { get; set; }

    public bool AclModified { get; set; }

    public bool OwnershipModified { get; set; }

    public bool TokenModified { get; set; }

    public bool AllPermissionsVerified =>
        Permissions.Count > 0 &&
        Permissions.All(x => x.AccessVerified);

    public int TotalPermissionCount => Permissions.Count;

    public int AllowedCount =>
        Permissions.Count(x =>
            x.Status == FileAccessStatus.Allowed);

    public int DeniedCount =>
        Permissions.Count(x =>
            x.Status == FileAccessStatus.Denied);

    public int UnknownCount =>
        Permissions.Count(x =>
            x.Status == FileAccessStatus.Unknown);

    public int NotTestedCount =>
        Permissions.Count(x =>
            x.Status == FileAccessStatus.NotTested);

    public int VerifiedCount =>
        Permissions.Count(x => x.AccessVerified);

    public List<DetailedAccessPermissionResult> Permissions
        { get; } = new();

    public List<string> Errors { get; } = new();

    public List<string> Limitations { get; } = new();
}
