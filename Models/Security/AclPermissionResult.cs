using System.Collections.Generic;
using System.Security.AccessControl;

namespace MSIRiskAnalyzer;

// 분석 대상 객체 유형
public enum AclObjectKind
{
    File,
    Directory
}

// 개별 권한 분석 항목
public enum AclPermissionKind
{
    ReadData,
    WriteData,
    AppendData,
    ExecuteFile,
    WriteAttributes,
    WriteExtendedAttributes,
    Delete,
    ChangePermissions,
    TakeOwnership,
    ReadPermissions,

    // 디렉터리 전용 권한
    ListDirectory,
    CreateFiles,
    CreateDirectories,
    Traverse,
    DeleteSubdirectoriesAndFiles
}

// ACL 근거 상태이며 실제 사용자 접근 결과와 구분
public enum AclPermissionStatus
{
    NotAnalyzed,
    AllowIndicator,
    DenyIndicator,
    Conflict,
    NotDetected,
    Unknown,
    NotApplicable
}

// 전체 ACL 분석 수행 상태
public enum AclPermissionAnalysisStatus
{
    NotAnalyzed,
    Completed,
    AccessRestricted,
    NotFound,
    Unsupported,
    Invalid,
    Failed
}

// 개별 권한에 대한 허용 및 제한 근거
public sealed class AclPermissionEvidence
{
    public AclPermissionKind Permission { get; set; }

    public FileSystemRights RequiredRights { get; set; }

    public AclPermissionStatus Status { get; set; }
        = AclPermissionStatus.NotAnalyzed;

    public List<AclRuleInfo> AllowRules { get; } = new();

    public List<AclRuleInfo> DenyRules { get; } = new();

    public bool EffectiveAccessVerified { get; set; }
}

// 대상 객체의 전체 ACL 분석 결과
public sealed class AclPermissionResult
{
    public string TargetPath { get; set; } = "";

    public AclObjectKind ObjectKind { get; set; }
        = AclObjectKind.File;

    public AclPermissionAnalysisStatus Status { get; set; }
        = AclPermissionAnalysisStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public string OwnerSid { get; set; } = "";

    public bool IsAccessRuleProtected { get; set; }

    public bool IsAccessRuleCanonical { get; set; }

    public bool IsNullDacl { get; set; }

    public bool IsEmptyDacl { get; set; }

    public bool HasUnsupportedAce { get; set; }

    public List<AclRuleInfo> Rules { get; } = new();

    public List<AclPermissionEvidence> Permissions { get; } = new();

    public List<string> Limitations { get; } = new();

    // 실제 파일 변경 및 사용자 접근 검증 여부
    public bool EffectiveAccessVerified { get; set; }

    public bool FileContentModified { get; set; }
}
