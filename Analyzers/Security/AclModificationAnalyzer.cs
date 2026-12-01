using System;
using System.Linq;

namespace MSIRiskAnalyzer;

// 기존 ACL 분석 결과에서 변경 관련 근거를 독립적으로 수집
public static class AclModificationAnalyzer
{
    private static readonly AclPermissionKind[]
        FilePermissions =
    {
        AclPermissionKind.WriteData,
        AclPermissionKind.AppendData,
        AclPermissionKind.WriteAttributes,
        AclPermissionKind.WriteExtendedAttributes,
        AclPermissionKind.Delete,
        AclPermissionKind.ChangePermissions,
        AclPermissionKind.TakeOwnership
    };

    private static readonly AclPermissionKind[]
        ParentPermissions =
    {
        AclPermissionKind.CreateFiles,
        AclPermissionKind.CreateDirectories,
        AclPermissionKind.DeleteSubdirectoriesAndFiles,
        AclPermissionKind.Delete,
        AclPermissionKind.ChangePermissions,
        AclPermissionKind.TakeOwnership
    };

    // 기존 경로 분석 결과를 재사용하며
    // 추가적인 파일 시스템 변경 작업은 수행하지 않음
    public static AclModificationResult Analyze(
        AclPathResult? pathResult)
    {
        var result = new AclModificationResult();

        result.Limitations.Add(
            "대표 사용자 그룹의 정적 ACL 근거만 수집합니다.");

        result.Limitations.Add(
            "개별 허용 근거는 실제 사용자의 접근 성공을 의미하지 않습니다.");

        result.Limitations.Add(
            "서로 다른 사용자 및 그룹의 권한을 합산하여 실제 접근 권한으로 확정하지 않습니다.");

        result.Limitations.Add(
            "파일 내용 변경 권한과 메타데이터 변경 권한을 구분합니다.");

        result.Limitations.Add(
            "실제 파일 삭제 및 교체 가능성은 검증하지 않습니다.");

        result.Limitations.Add(
            "파일 잠금, 사용자 토큰, 특권 및 실행 시점의 상태는 별도 검증 대상입니다.");

        result.Limitations.Add(
            "파일 및 디렉터리의 생성, 변경, 삭제를 수행하지 않습니다.");

        try
        {
            if (pathResult == null)
            {
                result.Status =
                    AclModificationAnalysisStatus.Invalid;

                result.Reason =
                    "입력 ACL 경로 분석 결과가 없습니다.";

                return result;
            }

            result.TargetPath =
                pathResult.TargetPath;

            result.PathAnalysisStatus =
                pathResult.Status;

            // 미지원 및 잘못된 경로는 추가 해석하지 않음
            if (pathResult.Status ==
                AclPathAnalysisStatus.Invalid)
            {
                result.Status =
                    AclModificationAnalysisStatus.Invalid;

                result.Reason = pathResult.Reason;

                return result;
            }

            if (pathResult.Status ==
                AclPathAnalysisStatus.Unsupported)
            {
                result.Status =
                    AclModificationAnalysisStatus.Unsupported;

                result.Reason = pathResult.Reason;

                return result;
            }

            if (pathResult.Status ==
                AclPathAnalysisStatus.Failed)
            {
                result.Status =
                    AclModificationAnalysisStatus.Failed;

                result.Reason = pathResult.Reason;

                return result;
            }

            var target =
                pathResult.TargetFileResult;

            // 직접 상위 디렉터리만 별도로 식별
            var parents = pathResult.Directories
                .Where(x =>
                    x.IsDirectParent &&
                    x.Depth == 0)
                .ToList();

            var parent = parents.Count == 1
                ? parents[0]
                : null;

            result.ParentPath =
                parent?.DirectoryPath ?? "";

            // 파일 자체의 개별 권한 근거 수집
            foreach (var permission in FilePermissions)
            {
                result.FileEvidence.Add(
                    ReadEvidence(
                        target,
                        result.TargetPath,
                        AclObjectKind.File,
                        permission));
            }

            // 직접 상위 디렉터리의 권한 근거 수집
            foreach (var permission in ParentPermissions)
            {
                result.ParentEvidence.Add(
                    ReadEvidence(
                        parent?.PermissionResult,
                        result.ParentPath,
                        AclObjectKind.Directory,
                        permission));
            }

            // 전체 근거 상태 집계
            var evidence = result.FileEvidence
                .Concat(result.ParentEvidence)
                .ToList();

            result.AllowIndicatorCount =
                evidence.Count(x =>
                    x.Status ==
                        AclPermissionStatus.AllowIndicator);

            result.DenyIndicatorCount =
                evidence.Count(x =>
                    x.Status ==
                        AclPermissionStatus.DenyIndicator);

            result.ConflictCount =
                evidence.Count(x =>
                    x.Status ==
                        AclPermissionStatus.Conflict);

            result.NotDetectedCount =
                evidence.Count(x =>
                    x.Status ==
                        AclPermissionStatus.NotDetected);

            result.UnknownCount =
                evidence.Count(x =>
                    x.Status ==
                        AclPermissionStatus.Unknown ||
                    x.Status ==
                        AclPermissionStatus.NotAnalyzed);

            // 전체 경로 분석이 불완전하면
            // 최종 분석 상태도 부분 완료로 유지
            if (pathResult.Status !=
                    AclPathAnalysisStatus.Completed ||
                result.UnknownCount > 0 ||
                parents.Count != 1)
            {
                result.Status =
                    AclModificationAnalysisStatus.Partial;

                result.Reason =
                    "일부 ACL 근거를 확인하지 못했습니다.";

                return result;
            }

            result.Status =
                AclModificationAnalysisStatus.Completed;

            result.Reason =
                "파일 및 직접 상위 디렉터리의 " +
                "변경 관련 ACL 근거 수집을 완료했습니다.";

            return result;
        }
        catch (Exception ex)
        {
            result.Status =
                AclModificationAnalysisStatus.Failed;

            result.Reason = ex.Message;

            return result;
        }
    }

    // 기존 개별 권한 분석 결과를 변경 없이 복사
    private static AclModificationEvidence ReadEvidence(
        AclPermissionResult? source,
        string objectPath,
        AclObjectKind expectedKind,
        AclPermissionKind permission)
    {
        var evidence = new AclModificationEvidence
        {
            ObjectPath = objectPath,
            ObjectKind = expectedKind,
            Permission = permission,
            Status = AclPermissionStatus.Unknown
        };

        if (source == null)
        {
            evidence.Reason =
                "해당 객체의 ACL 분석 결과가 없습니다.";

            return evidence;
        }

        if (source.ObjectKind != expectedKind)
        {
            evidence.Reason =
                "ACL 분석 결과의 객체 유형이 일치하지 않습니다.";

            return evidence;
        }

        if (!string.Equals(
                source.TargetPath,
                objectPath,
                StringComparison.OrdinalIgnoreCase))
        {
            evidence.Reason =
                "ACL 분석 결과의 대상 경로가 일치하지 않습니다.";

            return evidence;
        }

        if (source.Status !=
            AclPermissionAnalysisStatus.Completed)
        {
            evidence.Reason =
                $"ACL 분석 미완료: {source.Status}";

            return evidence;
        }

        var matches = source.Permissions
            .Where(x => x.Permission == permission)
            .ToList();

        if (matches.Count != 1)
        {
            evidence.Reason =
                "개별 권한 근거가 없거나 중복되어 있습니다.";

            return evidence;
        }

        var original = matches[0];

        evidence.Status = original.Status switch
        {
            AclPermissionStatus.AllowIndicator =>
                AclPermissionStatus.AllowIndicator,

            AclPermissionStatus.DenyIndicator =>
                AclPermissionStatus.DenyIndicator,

            AclPermissionStatus.Conflict =>
                AclPermissionStatus.Conflict,

            AclPermissionStatus.NotDetected =>
                AclPermissionStatus.NotDetected,

            _ =>
                AclPermissionStatus.Unknown
        };

        // 원본 ACE 정보를 보존
        evidence.AllowRules.AddRange(
            original.AllowRules.Select(CloneRule));

        evidence.DenyRules.AddRange(
            original.DenyRules.Select(CloneRule));

        evidence.Reason =
            "기존 개별 ACL 권한 분석 결과를 사용했습니다.";

        return evidence;
    }

    // 원본 분석 결과와 신규 결과의 변경 영향을 분리
    private static AclRuleInfo CloneRule(AclRuleInfo rule)
    {
        return new AclRuleInfo
        {
            Sid = rule.Sid,
            AccessType = rule.AccessType,
            OriginalRights = rule.OriginalRights,
            MappedRights = rule.MappedRights,
            OriginalMask = rule.OriginalMask,
            MappedMask = rule.MappedMask,
            ContainsGenericRights =
                rule.ContainsGenericRights,
            IsInherited = rule.IsInherited,
            InheritanceFlags = rule.InheritanceFlags,
            PropagationFlags = rule.PropagationFlags,
            AppliesToCurrentObject =
                rule.AppliesToCurrentObject,
            IsBroadUserGroup = rule.IsBroadUserGroup
        };
    }
}
