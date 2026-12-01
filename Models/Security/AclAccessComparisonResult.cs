using System.Collections.Generic;
using System.Linq;

namespace MSIRiskAnalyzer;

// 통합 권한 비교 수행 상태
public enum AclAccessComparisonStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    Invalid,
    Failed
}

// 개별 권한 비교 상태
public enum AclAccessRelationship
{
    NotAnalyzed,
    AllowConsistent,
    DenyConsistentCandidate,
    AllowDenyDifference,
    DenyAllowDifference,
    ConflictObserved,
    AdditionalPrincipalReview,
    NoAllowIndicator,
    StaticUnknown,
    RuntimeUnknown,
    RuntimeNotTested,
    InvalidEvidence
}

// 개별 권한 비교 결과
public sealed class AclAccessComparisonEntry
{
    public AclPermissionKind Permission { get; set; }

    public AclPermissionStatus StaticStatus { get; set; }
        = AclPermissionStatus.NotAnalyzed;

    public FileAccessStatus RuntimeStatus { get; set; }
        = FileAccessStatus.NotTested;

    public DetailedAccessEvidenceKind EvidenceKind { get; set; }

    public AclAccessRelationship Relationship { get; set; }

    public string Reason { get; set; } = "";

    public bool StaticEvidenceAvailable { get; set; }

    public bool RuntimeAccessAttempted { get; set; }

    public bool RuntimeAccessVerified { get; set; }

    public bool AdditionalReviewRequired { get; set; }

    public bool IndividualPermissionDeniedVerified { get; set; }
}

// 통합 ACL 및 실제 접근 비교 결과
public sealed class AclAccessComparisonResult
{
    public string TargetPath { get; set; } = "";

    public AclObjectKind ObjectKind { get; set; }

    public AclAccessComparisonStatus Status { get; set; }

    public string Reason { get; set; } = "";

    public AclPermissionAnalysisStatus StaticAnalysisStatus
        { get; set; }

    public DetailedEffectiveAccessStatus RuntimeAnalysisStatus
        { get; set; }

    public bool TargetPathMatched { get; set; }

    public bool ObjectKindMatched { get; set; }

    public bool RuntimeContextVerified { get; set; }

    public bool StandardUserCandidate { get; set; }

    public bool StandardUserAccountVerified { get; set; }

    public bool EffectiveAccessFullyVerified { get; set; }

    public bool UnauthorizedPrivilegeEscalationVerified
        { get; set; }

    public bool RiskVerdictChanged { get; set; }

    public bool FileContentModified { get; set; }

    public bool AclModified { get; set; }

    public bool OwnershipModified { get; set; }

    public bool SourceModificationReported { get; set; }

    public List<AclAccessComparisonEntry> Entries
        { get; } = new();

    public List<string> Limitations { get; } = new();

    public List<string> Errors { get; } = new();

    public int TotalCount => Entries.Count;

    public int AllowConsistentCount =>
        Entries.Count(x =>
            x.Relationship ==
                AclAccessRelationship.AllowConsistent);

    public int DenyConsistentCandidateCount =>
        Entries.Count(x =>
            x.Relationship ==
                AclAccessRelationship.DenyConsistentCandidate);

    public int DifferenceCount =>
        Entries.Count(x =>
            x.Relationship ==
                AclAccessRelationship.AllowDenyDifference ||
            x.Relationship ==
                AclAccessRelationship.DenyAllowDifference);

    public int ConflictCount =>
        Entries.Count(x =>
            x.Relationship ==
                AclAccessRelationship.ConflictObserved);

    public int RuntimeNotTestedCount =>
        Entries.Count(x =>
            x.Relationship ==
                AclAccessRelationship.RuntimeNotTested);

    public int RuntimeVerifiedCount =>
        Entries.Count(x => x.RuntimeAccessVerified);

    public int ReviewRequiredCount =>
        Entries.Count(x => x.AdditionalReviewRequired);
}
