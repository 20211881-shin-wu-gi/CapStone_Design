using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 정적 ACL 근거와 실제 접근 결과를 비파괴적으로 비교
public static class AclAccessComparisonAnalyzer
{
    private static readonly AclPermissionKind[] FilePermissions =
    {
        AclPermissionKind.ReadData,
        AclPermissionKind.WriteData,
        AclPermissionKind.AppendData,
        AclPermissionKind.ExecuteFile,
        AclPermissionKind.WriteAttributes,
        AclPermissionKind.WriteExtendedAttributes,
        AclPermissionKind.Delete,
        AclPermissionKind.ChangePermissions,
        AclPermissionKind.TakeOwnership,
        AclPermissionKind.ReadPermissions
    };

    private static readonly AclPermissionKind[] DirectoryPermissions =
    {
        AclPermissionKind.ListDirectory,
        AclPermissionKind.CreateFiles,
        AclPermissionKind.CreateDirectories,
        AclPermissionKind.Traverse,
        AclPermissionKind.DeleteSubdirectoriesAndFiles,
        AclPermissionKind.WriteAttributes,
        AclPermissionKind.WriteExtendedAttributes,
        AclPermissionKind.Delete,
        AclPermissionKind.ChangePermissions,
        AclPermissionKind.TakeOwnership,
        AclPermissionKind.ReadPermissions
    };

    // 파일의 정적 ACL 및 실제 접근 결과 수집
    public static AclAccessComparisonResult AnalyzeFile(
        string path)
    {
        return Compare(
            AclPermissionAnalyzer.AnalyzeFile(path),
            DetailedEffectiveAccessAnalyzer.AnalyzeFile(path));
    }

    // 디렉터리의 정적 ACL 및 실제 접근 결과 수집
    public static AclAccessComparisonResult AnalyzeDirectory(
        string path)
    {
        return Compare(
            AclPermissionAnalyzer.AnalyzeDirectory(path),
            DetailedEffectiveAccessAnalyzer.AnalyzeDirectory(path));
    }

    // 기존 분석 결과를 입력받아 권한별 비교 수행
    public static AclAccessComparisonResult Compare(
        AclPermissionResult? staticResult,
        DetailedEffectiveAccessResult? runtimeResult)
    {
        var result = new AclAccessComparisonResult();

        InitializeLimitations(result);

        try
        {
            if (staticResult == null || runtimeResult == null)
            {
                return Invalid(
                    result,
                    "정적 ACL 또는 실제 접근 분석 결과가 없습니다.");
            }

            result.TargetPath = staticResult.TargetPath;
            result.ObjectKind = staticResult.ObjectKind;

            result.StaticAnalysisStatus =
                staticResult.Status;

            result.RuntimeAnalysisStatus =
                runtimeResult.Status;

            result.RuntimeContextVerified =
                runtimeResult.ContextVerified;

            result.StandardUserCandidate =
                runtimeResult.StandardUserCandidate;

            // 원본 분석 결과의 변경 보고 여부 보존
            result.SourceModificationReported =
                staticResult.FileContentModified ||
                runtimeResult.FileContentModified ||
                runtimeResult.FileCreated ||
                runtimeResult.DirectoryCreated ||
                runtimeResult.ObjectDeleted ||
                runtimeResult.ObjectReplaced ||
                runtimeResult.AclModified ||
                runtimeResult.OwnershipModified ||
                runtimeResult.TokenModified;

            if (result.SourceModificationReported)
            {
                return Invalid(
                    result,
                    "원본 분석 결과에 객체 또는 토큰 변경이 보고되었습니다.");
            }

            result.ObjectKindMatched =
                staticResult.ObjectKind ==
                    runtimeResult.ObjectKind;

            if (!result.ObjectKindMatched)
            {
                return Invalid(
                    result,
                    "두 분석 결과의 객체 유형이 다릅니다.");
            }

            if (result.ObjectKind != AclObjectKind.File &&
                result.ObjectKind != AclObjectKind.Directory)
            {
                return Invalid(
                    result,
                    "지원하지 않는 객체 유형입니다.");
            }

            // 동일한 경로 문자열인지 확인
            result.TargetPathMatched = PathsMatch(
                staticResult.TargetPath,
                runtimeResult.TargetPath);

            if (!result.TargetPathMatched)
            {
                return Invalid(
                    result,
                    "두 분석 결과의 대상 경로가 일치하지 않습니다.");
            }

            var expected =
                result.ObjectKind == AclObjectKind.File
                    ? FilePermissions
                    : DirectoryPermissions;

            var expectedSet = expected.ToHashSet();

            // 예상하지 않은 권한 항목 검출
            if (staticResult.Permissions.Any(x =>
                    !expectedSet.Contains(x.Permission)) ||
                runtimeResult.Permissions.Any(x =>
                    !expectedSet.Contains(x.Permission)))
            {
                return Invalid(
                    result,
                    "객체 유형에 맞지 않는 권한 항목이 존재합니다.");
            }

            var staticMap = staticResult.Permissions
                .GroupBy(x => x.Permission)
                .ToDictionary(x => x.Key, x => x.ToList());

            var runtimeMap = runtimeResult.Permissions
                .GroupBy(x => x.Permission)
                .ToDictionary(x => x.Key, x => x.ToList());

            bool staticAvailable =
                staticResult.Status ==
                    AclPermissionAnalysisStatus.Completed &&
                !staticResult.HasUnsupportedAce &&
                !staticResult.IsNullDacl;

            bool runtimeAvailable =
                runtimeResult.ContextVerified &&
                runtimeResult.StandardUserCandidate &&
                runtimeResult.TargetValidated &&
                (runtimeResult.Status ==
                    DetailedEffectiveAccessStatus.Completed ||
                 runtimeResult.Status ==
                    DetailedEffectiveAccessStatus.Partial);

            // 객체 유형별 권한을 동일한 순서로 비교
            foreach (var permission in expected)
            {
                var entry = new AclAccessComparisonEntry
                {
                    Permission = permission
                };

                result.Entries.Add(entry);

                bool hasStatic = staticMap.TryGetValue(
                    permission, out var staticItems);

                bool hasRuntime = runtimeMap.TryGetValue(
                    permission, out var runtimeItems);

                if (!hasStatic ||
                    !hasRuntime ||
                    staticItems!.Count != 1 ||
                    runtimeItems!.Count != 1)
                {
                    SetRelationship(
                        entry,
                        AclAccessRelationship.InvalidEvidence,
                        "권한 항목이 누락되었거나 중복되었습니다.",
                        true);

                    continue;
                }

                var acl = staticItems[0];
                var access = runtimeItems[0];

                entry.StaticStatus = acl.Status;
                entry.RuntimeStatus = access.Status;
                entry.EvidenceKind = access.EvidenceKind;

                entry.StaticEvidenceAvailable =
                    staticAvailable &&
                    IsKnownStaticStatus(acl.Status);

                entry.RuntimeAccessAttempted =
                    access.AccessAttempted;

                // 실제 접근 근거의 상태 및 확인 방법 검증
                if (!IsRuntimeEvidenceValid(
                    permission,
                    result.ObjectKind,
                    access))
                {
                    SetRelationship(
                        entry,
                        AclAccessRelationship.InvalidEvidence,
                        "실제 접근 상태와 검사 근거가 일치하지 않습니다.",
                        true);

                    continue;
                }

                if (access.AccessAttempted && !runtimeAvailable)
                {
                    SetRelationship(
                        entry,
                        AclAccessRelationship.InvalidEvidence,
                        "확인되지 않은 실행 컨텍스트에서 접근 검사가 보고되었습니다.",
                        true);

                    continue;
                }

                entry.RuntimeAccessVerified =
                    runtimeAvailable &&
                    access.AccessVerified &&
                    access.Status == FileAccessStatus.Allowed;

                // 미수행 권한을 허용 또는 거부로 추정하지 않음
                if (access.Status == FileAccessStatus.NotTested)
                {
                    SetRelationship(
                        entry,
                        AclAccessRelationship.RuntimeNotTested,
                        "실제 접근 검사를 수행하지 않았습니다.",
                        true);

                    continue;
                }

                if (!runtimeAvailable ||
                    access.Status == FileAccessStatus.Unknown)
                {
                    SetRelationship(
                        entry,
                        AclAccessRelationship.RuntimeUnknown,
                        "실제 접근 결과를 확정할 수 없습니다.",
                        true);

                    continue;
                }

                if (!entry.StaticEvidenceAvailable)
                {
                    SetRelationship(
                        entry,
                        AclAccessRelationship.StaticUnknown,
                        "비교 가능한 정적 ACL 근거가 부족합니다.",
                        true);

                    continue;
                }

                ComparePermission(entry);
            }

            // 미검증 및 불완전 근거가 존재하면 부분 분석 유지
            bool incomplete =
                !staticAvailable ||
                !runtimeAvailable ||
                result.Entries.Any(x =>
                    !x.RuntimeAccessVerified ||
                    x.AdditionalReviewRequired);

            result.Status = incomplete
                ? AclAccessComparisonStatus.Partial
                : AclAccessComparisonStatus.Completed;

            result.Reason = incomplete
                ? "비교를 수행했으나 미검증 또는 추가 검토 항목이 존재합니다."
                : "지원되는 권한 비교를 완료했습니다.";

            return result;
        }
        catch (Exception ex)
        {
            result.Status =
                AclAccessComparisonStatus.Failed;

            result.Reason = ex.Message;
            result.Errors.Add(ex.Message);

            return result;
        }
    }

    // 정규화된 절대 경로 비교
    private static bool PathsMatch(
        string? first,
        string? second)
    {
        if (string.IsNullOrWhiteSpace(first) ||
            string.IsNullOrWhiteSpace(second) ||
            !Path.IsPathFullyQualified(first) ||
            !Path.IsPathFullyQualified(second))
        {
            return false;
        }

        string left = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(first));

        string right = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(second));

        // 경로의 대소문자 차이도 보수적으로 구분
        return string.Equals(
            left,
            right,
            StringComparison.Ordinal);
    }

    // 비교 가능한 정적 ACL 상태 확인
    private static bool IsKnownStaticStatus(
        AclPermissionStatus status)
    {
        return status ==
                    AclPermissionStatus.AllowIndicator ||
               status ==
                    AclPermissionStatus.DenyIndicator ||
               status ==
                    AclPermissionStatus.Conflict ||
               status ==
                    AclPermissionStatus.NotDetected;
    }

    // 실제 접근 검사 근거의 내부 일관성 확인
    private static bool IsRuntimeEvidenceValid(
        AclPermissionKind permission,
        AclObjectKind objectKind,
        DetailedAccessPermissionResult access)
    {
        if (access.Status == FileAccessStatus.NotTested)
        {
            return !access.AccessAttempted &&
                   !access.AccessVerified;
        }

        if (!access.AccessAttempted)
            return false;

        if (access.Status != FileAccessStatus.Allowed &&
            access.Status != FileAccessStatus.Denied &&
            access.Status != FileAccessStatus.Unknown)
        {
            return false;
        }

        if (access.AccessVerified !=
            (access.Status == FileAccessStatus.Allowed))
        {
            return false;
        }

        if (objectKind == AclObjectKind.File &&
            (permission == AclPermissionKind.ReadData ||
             permission == AclPermissionKind.WriteData))
        {
            return access.EvidenceKind ==
                DetailedAccessEvidenceKind.FileOpen;
        }

        if (objectKind == AclObjectKind.Directory &&
            permission == AclPermissionKind.ListDirectory)
        {
            return access.EvidenceKind ==
                DetailedAccessEvidenceKind.DirectoryEnumeration;
        }

        // 현재 분석기가 지원하지 않는 접근 근거는 제외
        return false;
    }

    // 정적 ACL과 실제 접근 결과의 관계 분류
    private static void ComparePermission(
        AclAccessComparisonEntry entry)
    {
        bool allowed =
            entry.RuntimeStatus == FileAccessStatus.Allowed;

        switch (entry.StaticStatus)
        {
            case AclPermissionStatus.AllowIndicator:

                SetRelationship(
                    entry,
                    allowed
                        ? AclAccessRelationship.AllowConsistent
                        : AclAccessRelationship.AllowDenyDifference,
                    allowed
                        ? "대표 그룹의 허용 근거와 실제 접근 성공이 관찰되었습니다."
                        : "허용 근거가 있으나 실제 접근 요청은 거부되었습니다.",
                    !allowed);

                break;

            case AclPermissionStatus.DenyIndicator:

                SetRelationship(
                    entry,
                    allowed
                        ? AclAccessRelationship.DenyAllowDifference
                        : AclAccessRelationship.DenyConsistentCandidate,
                    allowed
                        ? "거부 근거가 있으나 실제 접근 요청은 성공했습니다."
                        : "거부 근거와 실제 요청 거부가 관찰되었습니다. 직접적인 인과관계는 미확정입니다.",
                    true);

                break;

            case AclPermissionStatus.Conflict:

                SetRelationship(
                    entry,
                    AclAccessRelationship.ConflictObserved,
                    "Allow 및 Deny 근거가 공존합니다. 실제 접근 결과를 별도로 보존합니다.",
                    true);

                break;

            case AclPermissionStatus.NotDetected:

                SetRelationship(
                    entry,
                    allowed
                        ? AclAccessRelationship.AdditionalPrincipalReview
                        : AclAccessRelationship.NoAllowIndicator,
                    allowed
                        ? "대표 그룹 허용 근거 없이 접근에 성공했습니다. 개별 SID 및 추가 그룹 검토가 필요합니다."
                        : "대표 그룹 허용 근거가 없으며 접근 요청이 거부되었습니다.",
                    true);

                break;

            default:

                SetRelationship(
                    entry,
                    AclAccessRelationship.StaticUnknown,
                    "정적 ACL 근거를 확정할 수 없습니다.",
                    true);

                break;
        }
    }

    // 권한 비교 상태 및 설명 기록
    private static void SetRelationship(
        AclAccessComparisonEntry entry,
        AclAccessRelationship relationship,
        string reason,
        bool reviewRequired)
    {
        entry.Relationship = relationship;
        entry.Reason = reason;
        entry.AdditionalReviewRequired = reviewRequired;
    }

    // 잘못된 입력 결과 처리
    private static AclAccessComparisonResult Invalid(
        AclAccessComparisonResult result,
        string reason)
    {
        result.Status =
            AclAccessComparisonStatus.Invalid;

        result.Reason = reason;
        result.Errors.Add(reason);

        return result;
    }

    // 통합 분석 결과의 해석 범위 기록
    private static void InitializeLimitations(
        AclAccessComparisonResult result)
    {
        result.Limitations.Add(
            "정적 ACL은 대표 사용자 그룹의 권한 근거를 분석합니다.");

        result.Limitations.Add(
            "실제 접근 결과는 현재 실행 컨텍스트의 접근 요청 결과입니다.");

        result.Limitations.Add(
            "두 결과의 일치가 동일한 ACE에 의한 접근 성공을 증명하지는 않습니다.");

        result.Limitations.Add(
            "복합 파일 열기 요청 거부는 개별 권한 비트의 거부를 확정하지 않습니다.");

        result.Limitations.Add(
            "대표 그룹의 허용 근거 미탐지는 전체 사용자의 접근 불가를 의미하지 않습니다.");

        result.Limitations.Add(
            "동일한 경로 문자열이 동일한 파일 시스템 객체를 보장하지는 않습니다.");

        result.Limitations.Add(
            "두 분석 사이에 경로, ACL 및 보안 토큰이 변경될 수 있습니다.");

        result.Limitations.Add(
            "원본 분석 결과의 진위성과 생성 시점은 별도로 검증하지 않습니다.");

        result.Limitations.Add(
            "미수행 권한은 실제 접근 미검증 상태로 유지합니다.");

        result.Limitations.Add(
            "실제 파일 변경, 삭제, 교체 및 권한 변경을 수행하지 않습니다.");

        result.Limitations.Add(
            "기존 위험 판정과 권한상승 검증 상태를 변경하지 않습니다.");
    }
}
