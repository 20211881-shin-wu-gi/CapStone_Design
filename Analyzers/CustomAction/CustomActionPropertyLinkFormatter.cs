using System;
using System.Text;

namespace MSIRiskAnalyzer;

public static class CustomActionPropertyLinkFormatter
{
    public static void Append(
        StringBuilder output,
        CustomActionInfo action)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(action);

        // 연결이 없는 Action의 불필요한 출력 생략
        if (action.PropertyLinks.Count == 0)
            return;

        output.AppendLine();
        output.AppendLine("[PROPERTY LINK ANALYSIS]");

        output.AppendLine(
            $"Link Entries: {action.PropertyLinks.Count}");

        foreach (var link in action.PropertyLinks)
        {
            // 속성값 원문은 출력하지 않음
            output.AppendLine(
                $"Setter Action: {Safe(link.SetterAction)}");

            output.AppendLine(
                $"Consumer Action: {Safe(link.ConsumerAction)}");

            output.AppendLine(
                $"Property Name: {Safe(link.PropertyName)}");

            output.AppendLine(
                $"Link Kind: {Safe(link.LinkKind)}");

            output.AppendLine(
                $"Sequence Table: {Safe(link.SequenceTable)}");

            output.AppendLine(
                $"Setter Sequence: {link.SetterSequence?.ToString() ?? "UNKNOWN"}");

            output.AppendLine(
                $"Consumer Sequence: {link.ConsumerSequence?.ToString() ?? "UNKNOWN"}");

            output.AppendLine(
                $"Sequence Status: {Safe(link.SequenceStatus)}");

            output.AppendLine(
                $"Condition Text Matches: {link.ConditionTextMatches}");

            output.AppendLine(
                "Runtime Data Transfer Verified: False");

            output.AppendLine(
                "Runtime Execution Verified: False");

            output.AppendLine(new string('-', 40));
        }

        output.AppendLine(
            "Property Values: NOT DISPLAYED");

        output.AppendLine(
            "Runtime Verification Required: True");

        output.AppendLine(
            "Note: Static links do not confirm actual data transfer.");

        output.AppendLine(
            "Note: Risk verdict is evaluated separately.");

        output.AppendLine();
    }

    // 외부 MSI 문자열에 의한 보고서 줄 구조 변경 방지
    // 설정값의 원문 대신 해석 상태와 제한사항만 출력
    public static void AppendValueAnalysis(
        StringBuilder output,
        System.Collections.Generic.IReadOnlyList<
            CustomActionPropertyValueResult> results)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(results);

        if (results.Count == 0)
            return;

        output.AppendLine();
        output.AppendLine("[PROPERTY VALUE ANALYSIS]");
        output.AppendLine($"Analyzed Values: {results.Count}");

        foreach (var result in results)
        {
            output.AppendLine(
                $"Setter Action: {Safe(result.SetterAction)}");

            output.AppendLine(
                $"Consumer Action: {Safe(result.ConsumerAction)}");

            output.AppendLine(
                $"Property Name: {Safe(result.PropertyName)}");

            output.AppendLine(
                $"Link Kind: {Safe(result.LinkKind)}");

            output.AppendLine(
                $"Value Status: {Safe(result.Status)}");

            output.AppendLine(
                $"Reference Count: {result.ReferenceCount}");

            output.AppendLine(
                $"Sensitive Reference: {result.ContainsSensitiveReference}");

            string limitation = result.Status switch
            {
                "LITERAL CANDIDATE" =>
                    "Static literal candidate only.",

                "ESTIMATED CANDIDATE" =>
                    "Static estimate; actual runtime value is unknown.",

                "UNSUPPORTED" =>
                    "Formatted expression is not currently supported.",

                "RUNTIME REQUIRED" =>
                    "Runtime property or reference must be collected.",

                "REDACTED" =>
                    "Sensitive property value is protected.",

                "ORDER NOT CONFIRMED" =>
                    "Setter execution order is not confirmed.",

                "CONDITION NOT CONFIRMED" =>
                    "Setter and consumer conditions differ.",

                "PARTIAL" =>
                    "Only part of the expression could be resolved.",

                "INVALID" =>
                    "Invalid formatted expression.",

                "EMPTY VALUE" =>
                    "Setter value is empty.",

                _ =>
                    "Additional verification is required."
            };

            output.AppendLine(
                $"Limitation: {limitation}");

            output.AppendLine(
                "Runtime Value Verified: False");

            output.AppendLine(
                "Runtime Execution Verified: False");

            output.AppendLine(new string('-', 40));
        }

        output.AppendLine(
            "Raw Property Values: NOT DISPLAYED");

        output.AppendLine(
            "Risk Verdict Changed: False");

        output.AppendLine();
    }

    private static string Safe(string value)
    {
        if (string.IsNullOrEmpty(value))
            return "UNKNOWN";

        var result = new StringBuilder();

        foreach (char ch in value)
        {
            result.Append(
                char.IsControl(ch) ? ' ' : ch);
        }

        return result.ToString();
    }
}