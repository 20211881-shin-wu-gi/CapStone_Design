using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 파일 변경 관련 ACL 분석 상태
public enum AclModificationAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    Invalid,
    Unsupported,
    Failed
}

// 개별 객체에서 수집한 권한 근거
public sealed class AclModificationEvidence
{
    public string ObjectPath { get; set; } = "";

    public AclObjectKind ObjectKind { get; set; }

    public AclPermissionKind Permission { get; set; }

    public AclPermissionStatus Status { get; set; }
        = AclPermissionStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public List<AclRuleInfo> AllowRules { get; } = new();

    public List<AclRuleInfo> DenyRules { get; } = new();

    public bool EffectiveAccessVerified { get; set; }
}

// 파일 및 디렉터리 변경 관련 근거의 구조화 결과
public sealed class AclModificationResult
{
    public string TargetPath { get; set; } = "";

    public string ParentPath { get; set; } = "";

    public AclModificationAnalysisStatus Status { get; set; }
        = AclModificationAnalysisStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public AclPathAnalysisStatus PathAnalysisStatus { get; set; }
        = AclPathAnalysisStatus.NotAnalyzed;

    public List<AclModificationEvidence> FileEvidence { get; }
        = new();

    public List<AclModificationEvidence> ParentEvidence { get; }
        = new();

    public List<string> Limitations { get; } = new();

    public int AllowIndicatorCount { get; set; }

    public int DenyIndicatorCount { get; set; }

    public int ConflictCount { get; set; }

    public int NotDetectedCount { get; set; }

    public int UnknownCount { get; set; }

    // 정적 ACL 근거와 실제 접근 검증 상태를 분리
    public bool EffectiveAccessVerified { get; set; }

    public bool DeletionVerified { get; set; }

    public bool ReplacementVerified { get; set; }

    public bool FileContentModified { get; set; }
}
