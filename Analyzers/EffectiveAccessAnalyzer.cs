using System;
using System.IO;
using System.Security.Principal;
using System.Text;

namespace MSIRiskAnalyzer;

public static class EffectiveAccessAnalyzer
{
    // 현재 실행 계정의 보안 컨텍스트 확인
    public static string Analyze(string path)
    {
        var output = new StringBuilder();

        output.AppendLine();
        output.AppendLine(
            "========== EFFECTIVE ACCESS ANALYSIS ==========");

        using WindowsIdentity identity =
            WindowsIdentity.GetCurrent();

        var principal = new WindowsPrincipal(identity);

        bool isAdministrator = principal.IsInRole(
            WindowsBuiltInRole.Administrator);

        output.AppendLine($"Current User : {identity.Name}");
        output.AppendLine($"User SID     : {identity.User?.Value}");
        output.AppendLine($"Administrator: {isAdministrator}");
        output.AppendLine($"Target Path  : {path}");

        // 관리자 실행 결과를 표준 사용자 권한으로 오인하지 않도록 제한
        if (isAdministrator || identity.IsSystem)
        {
            output.AppendLine(
                "Status : STANDARD USER CONTEXT REQUIRED");

            return output.ToString();
        }

        // 현재 사용자의 파일 읽기 접근 여부 확인
        try
        {
            using var stream = File.Open(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            output.AppendLine("Read Access : ALLOWED");
        }
        catch (UnauthorizedAccessException)
        {
            output.AppendLine("Read Access : DENIED");
        }
        catch (Exception ex)
        {
            output.AppendLine("Read Access : UNKNOWN");
            output.AppendLine($"Reason : {ex.Message}");
        }

        // 파일을 변경하지 않고 쓰기 접근 요청 결과만 확인
        try
        {
            using var stream = File.Open(
                path,
                FileMode.Open,
                FileAccess.Write,
                FileShare.ReadWrite | FileShare.Delete);

            output.AppendLine("Write Access : ALLOWED");
        }
        catch (UnauthorizedAccessException)
        {
            output.AppendLine("Write Access : DENIED");
        }
        catch (Exception ex)
        {
            output.AppendLine("Write Access : UNKNOWN");
            output.AppendLine($"Reason : {ex.Message}");
        }

        output.AppendLine(
            "Note : No file content was modified.");

        return output.ToString();
    }
}
