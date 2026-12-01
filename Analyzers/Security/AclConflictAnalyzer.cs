using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;

namespace MSIRiskAnalyzer;

// 정적 ACL 근거의 권한 비트 중첩 분석
public static class AclConflictAnalyzer
{
    // 비정상적으로 큰 ACL의 분석 비용 제한
    private const long MaximumComparisons = 1000000;
    private const int MaximumEvidenceCount = 10000;

    public static AclConflictResult Analyze(
        AclPermissionResult? source)
    {
        var result = new AclConflictResult();

        result.Limitations.Add(
            "정적 Allow 및 Deny 권한 비트의 중첩을 분석합니다.");

        result.Limitations.Add(
            "동일 SID의 중첩도 실제 접근 거부를 확정하지 않습니다.");

        result.Limitations.Add(
            "서로 다른 SID의 실제 그룹 소속 관계는 확인하지 않습니다.");

        result.Limitations.Add(
            "Windows 접근 검사 순서 및 사용자 토큰 검증을 대체하지 않습니다.");

        result.Limitations.Add(
            "현재 객체에 적용되지 않는 ACE는 분석에서 제외합니다.");

        result.Limitations.Add(
            "기존 세부 권한 분석 범위에 포함된 권한만 검사합니다.");

        result.Limitations.Add(
            "파일 시스템 및 ACL을 변경하지 않습니다.");

        try
        {
            if (source == null)
            {
                result.Status =
                    AclConflictAnalysisStatus.Invalid;

                result.Reason =
                    "입력 ACL 분석 결과가 없습니다.";

                return result;
            }

            result.TargetPath = source.TargetPath;
            result.ObjectKind = source.ObjectKind;
            result.SourceStatus = source.Status;
            result.TotalRuleCount = source.Rules.Count;

            if (source.Status !=
                AclPermissionAnalysisStatus.Completed)
            {
                result.Status =
                    AclConflictAnalysisStatus.Partial;

                result.Reason =
                    $"원본 ACL 분석 미완료: {source.Status}";

                return result;
            }

            var allowRules = new List<AclRuleInfo>();
            var denyRules = new List<AclRuleInfo>();

            // 현재 객체에 적용되는 유효 ACE 분리
            foreach (var rule in source.Rules)
            {
                bool inheritOnly =
                    (rule.PropagationFlags &
                     PropagationFlags.InheritOnly) != 0;

                if (inheritOnly ||
                    !rule.AppliesToCurrentObject)
                {
                    result.ExcludedRuleCount++;
                    continue;
                }

                if (AclPrincipalAnalyzer.ClassifySid(
                        rule.Sid) ==
                    AclPrincipalKind.Invalid)
                {
                    result.InvalidRuleCount++;
                    continue;
                }

                if (rule.AccessType ==
                    AccessControlType.Allow)
                {
                    allowRules.Add(rule);
                }
                else if (rule.AccessType ==
                    AccessControlType.Deny)
                {
                    denyRules.Add(rule);
                }
                else
                {
                    result.InvalidRuleCount++;
                }
            }

            result.ApplicableAllowCount =
                allowRules.Count;

            result.ApplicableDenyCount =
                denyRules.Count;

            // 기존 객체별 세부 권한 정의 재사용
            var permissionGroups = source.Permissions
                .GroupBy(x => x.Permission)
                .ToList();

            bool invalidPermissionDefinition = false;

            var expectedCount = source.ObjectKind switch
            {
                AclObjectKind.File => 10,
                AclObjectKind.Directory => 11,
                _ => 0
            };

            if (expectedCount == 0 ||
                permissionGroups.Count != expectedCount)
            {
                invalidPermissionDefinition = true;
            }

            long comparisons = 0;

            foreach (var group in permissionGroups)
            {
                if (group.Count() != 1)
                {
                    invalidPermissionDefinition = true;
                    continue;
                }

                var permission = group.Single();

                uint requiredMask =
                    unchecked((uint)permission.RequiredRights);

                requiredMask =
                    AclRightsMapper.Map(requiredMask);

                if (requiredMask == 0)
                {
                    invalidPermissionDefinition = true;
                    continue;
                }

                if (permission.Status ==
                        AclPermissionStatus.Unknown ||
                    permission.Status ==
                        AclPermissionStatus.NotAnalyzed ||
                    permission.Status ==
                        AclPermissionStatus.NotApplicable)
                {
                    invalidPermissionDefinition = true;
                    continue;
                }

                result.AnalyzedPermissionCount++;

                foreach (var allow in allowRules)
                {
                    uint allowMask =
                        AclRightsMapper.Map(
                            allow.MappedMask);

                    if ((allowMask & requiredMask) == 0)
                    {
                        continue;
                    }

                    foreach (var deny in denyRules)
                    {
                        comparisons++;

                        if (comparisons >
                            MaximumComparisons)
                        {
                            result.AnalysisLimitReached = true;

                            return Finish(
                                result,
                                true,
                                "최대 권한 비교 횟수에 도달했습니다.");
                        }

                        uint denyMask =
                            AclRightsMapper.Map(
                                deny.MappedMask);

                        // 같은 권한 비트가 실제로 중첩되는지 확인
                        uint overlappingMask =
                            allowMask &
                            denyMask &
                            requiredMask;

                        if (overlappingMask == 0)
                        {
                            continue;
                        }

                        if (result.Conflicts.Count >=
                            MaximumEvidenceCount)
                        {
                            result.AnalysisLimitReached = true;

                            return Finish(
                                result,
                                true,
                                "최대 중첩 근거 저장 개수에 도달했습니다.");
                        }

                        string allowSid =
                            new SecurityIdentifier(
                                allow.Sid).Value;

                        string denySid =
                            new SecurityIdentifier(
                                deny.Sid).Value;

                        bool sameSid = string.Equals(
                            allowSid,
                            denySid,
                            StringComparison.OrdinalIgnoreCase);

                        result.Conflicts.Add(
                            new AclConflictEvidence
                            {
                                Permission =
                                    permission.Permission,

                                Kind = sameSid
                                    ? AclConflictKind.SameSid
                                    : AclConflictKind.DifferentSid,

                                AllowSid = allowSid,
                                DenySid = denySid,

                                AllowPrincipalKind =
                                    AclPrincipalAnalyzer.ClassifySid(
                                        allowSid),

                                DenyPrincipalKind =
                                    AclPrincipalAnalyzer.ClassifySid(
                                        denySid),

                                OverlappingMask =
                                    overlappingMask,

                                AllowIsInherited =
                                    allow.IsInherited,

                                DenyIsInherited =
                                    deny.IsInherited
                            });
                    }
                }
            }

            bool partial =
                source.HasUnsupportedAce ||
                result.InvalidRuleCount > 0 ||
                invalidPermissionDefinition;

            return Finish(
                result,
                partial,
                partial
                    ? "일부 권한 또는 ACE 정보를 해석하지 못했습니다."
                    : "권한별 Allow 및 Deny 중첩 분석을 완료했습니다.");
        }
        catch (Exception ex)
        {
            result.Status =
                AclConflictAnalysisStatus.Failed;

            result.Reason = ex.Message;

            return result;
        }
    }

    // 중첩 분석 결과 집계
    private static AclConflictResult Finish(
        AclConflictResult result,
        bool partial,
        string reason)
    {
        result.SameSidConflictCount =
            result.Conflicts.Count(
                x => x.Kind ==
                    AclConflictKind.SameSid);

        result.DifferentSidConflictCount =
            result.Conflicts.Count(
                x => x.Kind ==
                    AclConflictKind.DifferentSid);

        result.ConflictingPermissionCount =
            result.Conflicts
                .Select(x => x.Permission)
                .Distinct()
                .Count();

        result.Status = partial
            ? AclConflictAnalysisStatus.Partial
            : AclConflictAnalysisStatus.Completed;

        result.Reason = reason;

        return result;
    }
}
