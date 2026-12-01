using System;
using System.Collections.Generic;
using System.Linq;

namespace MSIRiskAnalyzer;

// CustomAction 전체 ACL 분석 상태
public enum CustomActionAclAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    NotApplicable,
    NoEligibleTargets,
    SensitiveRestricted,
    Invalid,
    Failed
}

// 개별 ACL 분석 대상의 검사 상태
public enum CustomActionAclInspectionStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    RuntimeRequired,
    NotFound,
    AccessRestricted,
    Unsupported,
    Invalid,
    SensitiveRestricted,
    Failed
}

// 개별 CustomAction 실행 대상의 통합 ACL 분석 결과
public sealed class CustomActionAclTargetResult
{
    // 경로 선정 단계의 원본 후보 정보
    public CustomActionAclTargetCandidate? Candidate { get; set; }

    // 개별 대상의 검사 상태
    public CustomActionAclInspectionStatus Status { get; set; }
        = CustomActionAclInspectionStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    // 후보 경로와 실제 검사 경로 구분
    public string InspectedPath { get; set; } = "";

    public AclObjectKind? ActualObjectKind { get; set; }

    public bool PathValidated { get; set; }

    public bool ObjectExistenceVerified { get; set; }

    public bool ObjectKindVerified { get; set; }

    public bool ObjectIdentityVerified { get; set; }

    // 기존 정적 ACL 분석 결과 재사용
    public AclPermissionResult? PermissionResult { get; set; }

    public AclPathResult? PathResult { get; set; }

    public AclModificationResult? ModificationResult { get; set; }

    public AclPrincipalResult? PrincipalResult { get; set; }

    public AclConflictResult? ConflictResult { get; set; }

    // 기존 실제 접근 분석 결과 재사용
    public DetailedEffectiveAccessResult? EffectiveAccessResult
        { get; set; }

    public AclAccessComparisonResult? ComparisonResult
        { get; set; }

    // 분석 수행 여부와 검증 완료 여부 구분
    public bool StaticAclAnalysisPerformed { get; set; }

    public bool EffectiveAccessAnalysisPerformed { get; set; }

    public bool ComparisonPerformed { get; set; }

    public bool RuntimeVerificationRequired { get; set; } = true;

    public bool RuntimePathVerified { get; set; }

    public bool RuntimeExecutionVerified { get; set; }

    public bool EffectiveAccessFullyVerified { get; set; }

    public bool UnauthorizedPrivilegeEscalationVerified
        { get; set; }

    // 분석 과정의 안전성 상태
    public bool FileContentModified { get; set; }

    public bool FileCreated { get; set; }

    public bool DirectoryCreated { get; set; }

    public bool ObjectDeleted { get; set; }

    public bool ObjectReplaced { get; set; }

    public bool AclModified { get; set; }

    public bool OwnershipModified { get; set; }

    public bool TokenModified { get; set; }

    public bool RiskVerdictChanged { get; set; }

    // 분석 제한 사항 및 오류 기록
    public List<string> Limitations { get; } = new();

    public List<string> Errors { get; } = new();

    // 하위 분석 결과에 기록된 변경 여부도 함께 확인
    public bool ModificationReported =>
        FileContentModified ||
        FileCreated ||
        DirectoryCreated ||
        ObjectDeleted ||
        ObjectReplaced ||
        AclModified ||
        OwnershipModified ||
        TokenModified ||
        PermissionResult?.FileContentModified == true ||
        PathResult?.FileContentModified == true ||
        ModificationResult?.FileContentModified == true ||
        EffectiveAccessResult?.FileContentModified == true ||
        EffectiveAccessResult?.FileCreated == true ||
        EffectiveAccessResult?.DirectoryCreated == true ||
        EffectiveAccessResult?.ObjectDeleted == true ||
        EffectiveAccessResult?.ObjectReplaced == true ||
        EffectiveAccessResult?.AclModified == true ||
        EffectiveAccessResult?.OwnershipModified == true ||
        EffectiveAccessResult?.TokenModified == true ||
        ComparisonResult?.FileContentModified == true ||
        ComparisonResult?.AclModified == true ||
        ComparisonResult?.OwnershipModified == true ||
        ComparisonResult?.SourceModificationReported == true;

    // 하위 비교 분석 결과의 위험 판정 변경 여부 확인
    public bool RiskVerdictChangeReported =>
        RiskVerdictChanged ||
        ComparisonResult?.RiskVerdictChanged == true;

    // 개별 대상의 추가 검토 필요 여부
    public bool AdditionalReviewRequired =>
        Status != CustomActionAclInspectionStatus.Completed ||
        !PathValidated ||
        !ObjectExistenceVerified ||
        !ObjectKindVerified ||
        !ObjectIdentityVerified ||
        !RuntimePathVerified ||
        !RuntimeExecutionVerified ||
        !EffectiveAccessFullyVerified ||
        ModificationReported ||
        RiskVerdictChangeReported ||
        Limitations.Count > 0 ||
        Errors.Count > 0 ||
        ComparisonResult?.ReviewRequiredCount > 0;
}

// CustomAction 단위 전체 ACL 분석 결과
public sealed class CustomActionAclAnalysisResult
{
    // CustomAction 식별 정보
    public string ActionName { get; set; } = "";

    public int OriginalType { get; set; }

    public int BaseType { get; set; }

    public bool IsExecutionAction { get; set; }

    public bool IsElevatedCandidate { get; set; }

    // 전체 분석 상태
    public CustomActionAclAnalysisStatus Status { get; set; }
        = CustomActionAclAnalysisStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    // 경로 선정 및 민감한 정보 처리 상태
    public bool TargetSelectionPerformed { get; set; }

    public bool ContainsSensitiveReference { get; set; }

    public bool RuntimeVerificationRequired { get; set; } = true;

    public bool RuntimePathVerified { get; set; }

    public bool RuntimeExecutionVerified { get; set; }

    public bool EffectiveAccessFullyVerified { get; set; }

    public bool UnauthorizedPrivilegeEscalationVerified
        { get; set; }

    public bool RiskVerdictChanged { get; set; }

    // 개별 경로 분석 결과
    public List<CustomActionAclTargetResult> Targets { get; }
        = new();

    public List<string> Limitations { get; } = new();

    public List<string> Errors { get; } = new();

    // 대상 및 상태별 개수 집계
    public int TotalTargetCount => Targets.Count;

    public int EligibleTargetCount => Targets.Count(target =>
        target.Candidate?.Status ==
            CustomActionAclTargetStatus.Candidate);

    public int CompletedTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.Completed);

    public int PartialTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.Partial);

    public int NotAnalyzedTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.NotAnalyzed);

    public int RuntimeRequiredTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.RuntimeRequired);

    public int NotFoundTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.NotFound);

    public int AccessRestrictedTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.AccessRestricted);

    public int UnsupportedTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.Unsupported);

    public int InvalidTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.Invalid);

    public int SensitiveRestrictedTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.SensitiveRestricted);

    public int FailedTargetCount => Targets.Count(target =>
        target.Status ==
            CustomActionAclInspectionStatus.Failed);

    // 실제 분석 수행 여부 집계
    public int StaticAnalyzedTargetCount => Targets.Count(target =>
        target.StaticAclAnalysisPerformed);

    public int EffectiveAccessAnalyzedTargetCount =>
        Targets.Count(target =>
            target.EffectiveAccessAnalysisPerformed);

    public int ComparedTargetCount => Targets.Count(target =>
        target.ComparisonPerformed);

    public int ReviewRequiredTargetCount => Targets.Count(target =>
        target.AdditionalReviewRequired);

    // 정적 ACL 및 실제 접근 비교 근거 집계
    public int TotalComparisonEntryCount => Targets.Sum(target =>
        target.ComparisonResult?.TotalCount ?? 0);

    public int RuntimeVerifiedPermissionCount => Targets.Sum(target =>
        target.ComparisonResult?.RuntimeVerifiedCount ?? 0);

    public int RuntimeNotTestedPermissionCount => Targets.Sum(target =>
        target.ComparisonResult?.RuntimeNotTestedCount ?? 0);

    public int AllowConsistentPermissionCount => Targets.Sum(target =>
        target.ComparisonResult?.AllowConsistentCount ?? 0);

    public int DenyConsistentCandidatePermissionCount =>
        Targets.Sum(target =>
            target.ComparisonResult?.DenyConsistentCandidateCount ?? 0);

    public int DifferencePermissionCount => Targets.Sum(target =>
        target.ComparisonResult?.DifferenceCount ?? 0);

    public int ConflictPermissionCount => Targets.Sum(target =>
        target.ComparisonResult?.ConflictCount ?? 0);

    // 하위 분석 결과의 변경 보고 여부 집계
    public bool ModificationReported =>
        Targets.Any(target => target.ModificationReported);

    public bool RiskVerdictChangeReported =>
        RiskVerdictChanged ||
        Targets.Any(target => target.RiskVerdictChangeReported);

    // 전체 분석 결과의 추가 검토 필요 여부
    public bool AdditionalReviewRequired =>
        Status != CustomActionAclAnalysisStatus.Completed ||
        !TargetSelectionPerformed ||
        ContainsSensitiveReference ||
        RuntimeVerificationRequired ||
        !RuntimePathVerified ||
        !RuntimeExecutionVerified ||
        !EffectiveAccessFullyVerified ||
        TotalTargetCount == 0 ||
        ReviewRequiredTargetCount > 0 ||
        ModificationReported ||
        RiskVerdictChangeReported ||
        Limitations.Count > 0 ||
        Errors.Count > 0;
}
