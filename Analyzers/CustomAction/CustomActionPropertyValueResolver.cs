using System;
using System.Collections.Generic;
using System.Linq;

namespace MSIRiskAnalyzer;

public sealed class CustomActionPropertyValueResult
{
    public string PropertyName { get; set; } = "";
    public string SetterAction { get; set; } = "";
    public string ConsumerAction { get; set; } = "";
    public string LinkKind { get; set; } = "";
    public string Status { get; set; } = "";
    public int ReferenceCount { get; set; }
    public bool ContainsSensitiveReference { get; set; }

    public bool RuntimeValueVerified => false;
    public bool RuntimeExecutionVerified => false;
    public bool RuntimeVerificationRequired => true;
}

public static class CustomActionPropertyValueResolver
{
    public static List<CustomActionPropertyValueResult> Analyze(
        CustomActionInfo action,
        List<MsiPropertyInfo>? properties = null,
        List<MsiDirectoryInfo>? directories = null,
        List<MsiFileInfo>? files = null,
        List<MsiComponentInfo>? components = null)
    {
        ArgumentNullException.ThrowIfNull(action);

        var results =
            new List<CustomActionPropertyValueResult>();

        foreach (var link in action.PropertyLinks)
        {
            var result = new CustomActionPropertyValueResult
            {
                PropertyName = link.PropertyName,
                SetterAction = link.SetterAction,
                ConsumerAction = link.ConsumerAction,
                LinkKind = link.LinkKind,
                Status = "RUNTIME REQUIRED"
            };

            results.Add(result);

            // 선행 설정 Action만 정적 값 해석 대상으로 사용
            if (link.SequenceStatus != "SetterBeforeConsumer")
            {
                result.Status = "ORDER NOT CONFIRMED";
                continue;
            }

            // 실행 조건이 다르면 실제 전달 여부를 추정하지 않음
            if (!link.ConditionTextMatches)
            {
                result.Status = "CONDITION NOT CONFIRMED";
                continue;
            }

            // 설정 대상이 Hidden Property이면 원문 분석 금지
            if (properties?.Any(p =>
                string.Equals(
                    p.Property,
                    link.PropertyName,
                    StringComparison.Ordinal) &&
                p.IsListedInMsiHiddenProperties) == true)
            {
                result.ContainsSensitiveReference = true;
                result.Status = "REDACTED";
                continue;
            }

            if (string.IsNullOrWhiteSpace(link.SetterValue))
            {
                result.Status = "EMPTY VALUE";
                continue;
            }

            // 기존 Formatted 문자열 해석기 재사용
            var formatted = MsiFormattedStringResolver.Resolve(
                link.SetterValue,
                properties,
                directories,
                files,
                components);

            result.ReferenceCount =
                formatted.TotalReferences;

            result.ContainsSensitiveReference =
                formatted.ContainsSensitiveReference;

            if (formatted.ContainsSensitiveReference)
            {
                result.Status = "REDACTED";
                continue;
            }

            // 정적 해석 상태만 기록하며 실제 전달값은 확정하지 않음
            result.Status = formatted.Status switch
            {
                "LITERAL" => "LITERAL CANDIDATE",
                "ESTIMATED" => "ESTIMATED CANDIDATE",
                "PARTIAL" => "PARTIAL",
                "INVALID" => "INVALID",
                "UNSUPPORTED" => "UNSUPPORTED",
                _ => "RUNTIME REQUIRED"
            };
        }

        return results;
    }
}