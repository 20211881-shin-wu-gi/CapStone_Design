using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;

namespace MSIRiskAnalyzer;

// 기존 ACL 결과에서 보안 주체별 ACE 정보를 구조화
public static class AclPrincipalAnalyzer
{
    // 알려진 SID를 표시 언어와 무관하게 분류
    public static AclPrincipalKind ClassifySid(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid))
        {
            return AclPrincipalKind.Invalid;
        }

        try
        {
            var identity = new SecurityIdentifier(sid);

            return identity.Value switch
            {
                "S-1-1-0" =>
                    AclPrincipalKind.Everyone,

                "S-1-5-11" =>
                    AclPrincipalKind.AuthenticatedUsers,

                "S-1-5-32-545" =>
                    AclPrincipalKind.BuiltinUsers,

                "S-1-5-32-544" =>
                    AclPrincipalKind.Administrators,

                "S-1-5-18" =>
                    AclPrincipalKind.System,

                "S-1-5-19" or "S-1-5-20" =>
                    AclPrincipalKind.ServiceAccount,

                _ =>
                    AclPrincipalKind.Other
            };
        }
        catch (ArgumentException)
        {
            return AclPrincipalKind.Invalid;
        }
    }

    // 대표 일반 사용자 그룹 여부 확인
    public static bool IsBroadUserGroup(
        AclPrincipalKind kind)
    {
        return kind == AclPrincipalKind.Everyone ||
            kind == AclPrincipalKind.AuthenticatedUsers ||
            kind == AclPrincipalKind.BuiltinUsers;
    }

    // 알려진 SID에 대한 고정 표시 이름 반환
    private static string GetDisplayName(
        string sid,
        AclPrincipalKind kind)
    {
        return kind switch
        {
            AclPrincipalKind.Everyone =>
                "Everyone",

            AclPrincipalKind.AuthenticatedUsers =>
                "Authenticated Users",

            AclPrincipalKind.BuiltinUsers =>
                "BUILTIN\\Users",

            AclPrincipalKind.Administrators =>
                "BUILTIN\\Administrators",

            AclPrincipalKind.System =>
                "NT AUTHORITY\\SYSTEM",

            AclPrincipalKind.ServiceAccount =>
                sid == "S-1-5-19"
                    ? "NT AUTHORITY\\LOCAL SERVICE"
                    : "NT AUTHORITY\\NETWORK SERVICE",

            AclPrincipalKind.Invalid =>
                "INVALID SID",

            _ =>
                sid
        };
    }

    // 유효한 SID를 표준 문자열 형태로 정규화
    private static string NormalizeSid(string? sid)
    {
        if (ClassifySid(sid) ==
            AclPrincipalKind.Invalid)
        {
            return sid ?? "";
        }

        return new SecurityIdentifier(sid!).Value;
    }

    // 기존 객체 ACL 분석 결과를 기반으로 집계
    public static AclPrincipalResult Analyze(
        AclPermissionResult? source)
    {
        var result = new AclPrincipalResult();

        result.Limitations.Add(
            "SID 및 ACE의 정적 정보를 집계합니다.");

        result.Limitations.Add(
            "기타 SID의 실제 계정 존재 여부와 계정 유형은 확정하지 않습니다.");

        result.Limitations.Add(
            "사용자별 실제 그룹 소속 여부를 확인하지 않습니다.");

        result.Limitations.Add(
            "Deny ACE의 존재만으로 실제 접근 거부를 확정하지 않습니다.");

        result.Limitations.Add(
            "ACE 집계는 Windows의 실제 접근 검사 순서를 대체하지 않습니다.");

        result.Limitations.Add(
            "InheritOnly 규칙은 현재 객체 적용 권한에서 제외합니다.");

        result.Limitations.Add(
            "파일 시스템 및 ACL을 변경하지 않습니다.");

        try
        {
            if (source == null)
            {
                result.Status =
                    AclPrincipalAnalysisStatus.Invalid;

                result.Reason =
                    "입력 ACL 분석 결과가 없습니다.";

                return result;
            }

            result.TargetPath = source.TargetPath;
            result.ObjectKind = source.ObjectKind;
            result.SourceStatus = source.Status;

            if (source.Status !=
                AclPermissionAnalysisStatus.Completed)
            {
                result.Status =
                    AclPrincipalAnalysisStatus.Partial;

                result.Reason =
                    $"원본 ACL 분석 미완료: {source.Status}";

                return result;
            }

            result.TotalRuleCount =
                source.Rules.Count;

            // SID별 규칙을 독립적으로 그룹화
            var groups = source.Rules.GroupBy(
                x => NormalizeSid(x.Sid),
                StringComparer.OrdinalIgnoreCase);

            foreach (var group in groups)
            {
                string sid = group.Key;

                var kind = ClassifySid(sid);

                var entry = new AclPrincipalEntry
                {
                    Sid = sid,
                    DisplayName =
                        GetDisplayName(sid, kind),

                    Kind = kind,

                    IsValidSid =
                        kind != AclPrincipalKind.Invalid,

                    IsBroadUserGroup =
                        IsBroadUserGroup(kind),

                    RuleCount = group.Count()
                };

                foreach (var rule in group)
                {
                    // 상속 전용 규칙은 현재 객체에서 제외
                    bool inheritOnly =
                        (rule.PropagationFlags &
                         PropagationFlags.InheritOnly) != 0;

                    if (inheritOnly)
                    {
                        entry.InheritOnlyCount++;
                        continue;
                    }

                    if (!rule.AppliesToCurrentObject)
                    {
                        continue;
                    }

                    entry.ApplicableRuleCount++;

                    if (rule.AccessType ==
                        AccessControlType.Allow)
                    {
                        if (rule.IsInherited)
                        {
                            entry.InheritedAllowCount++;
                        }
                        else
                        {
                            entry.ExplicitAllowCount++;
                        }
                    }
                    else if (rule.AccessType ==
                        AccessControlType.Deny)
                    {
                        if (rule.IsInherited)
                        {
                            entry.InheritedDenyCount++;
                        }
                        else
                        {
                            entry.ExplicitDenyCount++;
                        }
                    }
                }

                result.Principals.Add(entry);
            }

            // SID별 분석 결과 집계
            result.PrincipalCount =
                result.Principals.Count;

            result.BroadUserGroupCount =
                result.Principals.Count(
                    x => x.IsBroadUserGroup);

            result.OtherPrincipalCount =
                result.Principals.Count(
                    x => x.Kind == AclPrincipalKind.Other);

            result.InvalidSidCount =
                result.Principals.Count(
                    x => !x.IsValidSid);

            result.ApplicableAllowCount =
                result.Principals.Sum(
                    x => x.ExplicitAllowCount +
                         x.InheritedAllowCount);

            result.ExplicitDenyCount =
                result.Principals.Sum(
                    x => x.ExplicitDenyCount);

            result.InheritedDenyCount =
                result.Principals.Sum(
                    x => x.InheritedDenyCount);

            result.ApplicableDenyCount =
                result.ExplicitDenyCount +
                result.InheritedDenyCount;

            result.InheritOnlyCount =
                result.Principals.Sum(
                    x => x.InheritOnlyCount);

            // 잘못된 SID 및 지원하지 않는 ACE는
            // 분석 불확실성으로 유지
            bool unsupportedRule =
                source.Rules.Any(
                    x => x.AccessType !=
                            AccessControlType.Allow &&
                         x.AccessType !=
                            AccessControlType.Deny);

            if (result.InvalidSidCount > 0 ||
                source.HasUnsupportedAce ||
                unsupportedRule)
            {
                result.Status =
                    AclPrincipalAnalysisStatus.Partial;

                result.Reason =
                    "일부 SID 또는 ACE 정보를 해석하지 못했습니다.";

                return result;
            }

            result.Status =
                AclPrincipalAnalysisStatus.Completed;

            result.Reason =
                "SID별 Allow 및 Deny ACE 집계를 완료했습니다.";

            return result;
        }
        catch (Exception ex)
        {
            result.Status =
                AclPrincipalAnalysisStatus.Failed;

            result.Reason = ex.Message;

            return result;
        }
    }
}
