using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 전체 경로 ACL 분석 상태
public enum AclPathAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    Invalid,
    Unsupported,
    Failed
}

// 개별 디렉터리의 ACL 및 상속 정보
public sealed class AclDirectoryEntry
{
    public string DirectoryPath { get; set; } = "";

    // 직접 상위 디렉터리는 깊이 0
    public int Depth { get; set; }

    public bool IsDirectParent { get; set; }

    public bool IsRoot { get; set; }

    public AclPermissionResult PermissionResult { get; set; }
        = new();

    // ACL 조회가 완료된 경우에만 상속 정보 해석
    public bool InheritanceInformationAvailable { get; set; }

    public bool? IsInheritanceProtected { get; set; }

    public int ExplicitRuleCount { get; set; }

    public int InheritedRuleCount { get; set; }

    public int InheritOnlyRuleCount { get; set; }

    public int ObjectInheritRuleCount { get; set; }

    public int ContainerInheritRuleCount { get; set; }

    public int NoPropagateInheritRuleCount { get; set; }

    public int ApplicableRuleCount { get; set; }
}

// 대상 파일 및 전체 상위 경로의 구조화된 결과
public sealed class AclPathResult
{
    public string TargetPath { get; set; } = "";

    public AclPathAnalysisStatus Status { get; set; }
        = AclPathAnalysisStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public AclPermissionResult? TargetFileResult { get; set; }

    public List<AclDirectoryEntry> Directories { get; } = new();

    public List<string> Limitations { get; } = new();

    public bool RootReached { get; set; }

    public int CompletedDirectoryCount { get; set; }

    public int IncompleteDirectoryCount { get; set; }

    // 상속 원본 및 실제 사용자 접근 권한은 별도 검증 대상
    public bool InheritanceSourceVerified { get; set; }

    public bool EffectiveAccessVerified { get; set; }

    public bool FileContentModified { get; set; }
}
