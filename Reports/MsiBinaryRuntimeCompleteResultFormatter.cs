using System;
using System.Text;

namespace MSIRiskAnalyzer;

// MSI Binary 통합 검증 결과 출력
public static class MsiBinaryRuntimeCompleteResultFormatter
{
    public static string Format(
        MsiBinaryRuntimeCompleteResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var output = new StringBuilder();

        output.AppendLine("===== MSI BINARY COMPLETE VERIFICATION =====");

        output.AppendLine(
            $"Status: {Safe(result.Status)}");

        output.AppendLine(
            $"Verified: {result.Verified}");

        output.AppendLine(
            $"Action Name: {Safe(result.ActionName)}");

        output.AppendLine();
        output.AppendLine("----- Verification Checks -----");

        output.AppendLine(
            $"MSI Action Verified: {result.MsiActionVerified}");

        output.AppendLine(
            $"SYSTEM Identity Verified: {result.SystemIdentityVerified}");

        output.AppendLine(
            $"JSON Hash Verified: {result.JsonHashVerified}");

        output.AppendLine(
            $"Process Identity Verified: {result.ProcessIdentityVerified}");

        output.AppendLine(
            $"Sysmon DLL Load Verified: {result.SysmonLoadVerified}");

        output.AppendLine();
        output.AppendLine("----- Runtime Evidence -----");

        if (result.RuntimeResult == null)
        {
            output.AppendLine("Runtime Result: NOT AVAILABLE");
        }
        else
        {
            output.AppendLine("Runtime Result: AVAILABLE");
        }

        output.AppendLine();
        output.AppendLine("----- Verification Reason -----");

        output.AppendLine(
            string.IsNullOrWhiteSpace(result.Reason)
                ? "Reason: No additional information."
                : $"Reason: {Safe(result.Reason)}");

        output.AppendLine();
        output.AppendLine(
            "Note: This formatter does not change verification results.");

        return output.ToString();
    }

    // 설치 또는 복구 관측 결과의 통합 검증 내역 출력
    public static string FormatObservation(
        string title,
        System.Collections.Generic.IEnumerable<MsiBinaryRuntimeCompleteResult>? results)
    {
        var output = new StringBuilder();

        output.AppendLine();
        output.AppendLine($"===== {title} BINARY RUNTIME VERIFICATION =====");

        int count = 0;

        if (results != null)
        {
            foreach (var item in results)
            {
                if (item == null)
                    continue;

                count++;

                output.AppendLine();
                output.AppendLine($"--- Verification #{count} ---");
                output.AppendLine(Format(item));
            }
        }

        if (count == 0)
        {
            output.AppendLine("통합 검증 결과가 없습니다.");
        }

        return output.ToString();
    }
    // 출력 문자열의 null 및 빈 값 처리
    private static string Safe(string? value)
    {
        return string.IsNullOrWhiteSpace(value)
            ? "N/A"
            : value;
    }
}
