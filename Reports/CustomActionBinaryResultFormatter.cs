using System.Text;

namespace MSIRiskAnalyzer;

public static class CustomActionBinaryResultFormatter
{
    public static string Format(MsiBinaryReferenceResult? result)
    {
        var output = new StringBuilder();

        output.AppendLine("[BINARY RESOURCE ANALYSIS]");

        if (result == null)
        {
            output.AppendLine("Analysis Status: NOT AVAILABLE");
            return output.ToString();
        }

        output.AppendLine($"Action: {result.ActionName}");
        output.AppendLine($"Binary Name: {result.BinaryName}");
        output.AppendLine($"Base Type: {result.BaseType}");
        output.AppendLine($"Reference Status: {result.Status}");
        output.AppendLine($"Reference Verified: {result.ReferenceVerified}");
        output.AppendLine($"Content Status: {result.ContentStatus}");
        output.AppendLine($"Content Analyzed: {result.ContentAnalyzed}");
        output.AppendLine($"PE Image: {result.IsPeImage}");
        output.AppendLine($"DLL Image: {result.IsDllImage}");

        output.AppendLine(
            $"Machine: {FormatMachine(result.Machine)}");

        output.AppendLine(
            $"PE Characteristics: {FormatHex(result.PeCharacteristics)}");

        output.AppendLine(
            $"Content Size: {result.ContentSize} bytes");

        output.AppendLine(
            $"SHA-256: {FormatHash(result.ContentSha256)}");

        output.AppendLine(
            $"Content Analysis: {result.ContentAnalysisReason}");

        output.AppendLine(
            $"Runtime Path Verified: {result.RuntimePathVerified}");

        output.AppendLine(
            $"Runtime Execution Verified: {result.RuntimeExecutionVerified}");

        output.AppendLine(
            "ACL Analysis: Runtime path identification required");

        return output.ToString();
    }

    private static string FormatMachine(ushort? machine)
    {
        if (!machine.HasValue)
            return "UNKNOWN";

        return machine.Value switch
        {
            0x014C => "x86",
            0x8664 => "x64",
            0xAA64 => "ARM64",
            0x01C4 => "ARM",
            _ => $"UNKNOWN (0x{machine.Value:X4})"
        };
    }

    private static string FormatHex(ushort? value)
    {
        return value.HasValue
            ? $"0x{value.Value:X4}"
            : "NOT AVAILABLE";
    }

    private static string FormatHash(string? hash)
    {
        return !string.IsNullOrWhiteSpace(hash)
            ? hash
            : "NOT AVAILABLE";
    }
}