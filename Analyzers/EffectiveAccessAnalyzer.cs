using System;
using System.IO;
using System.Security.Principal;
using System.Text;

namespace MSIRiskAnalyzer;

public static class EffectiveAccessAnalyzer
{
    // 기존 UI 및 분석 모듈과의 호환성 유지
    public static string Analyze(string path)
    {
        return AnalyzeStructured(path).Evidence;
    }

    // 구조화된 파일 접근 검사 결과 반환
    public static EffectiveAccessResult AnalyzeStructured(
        string path)
    {
        var result = new EffectiveAccessResult
        {
            TargetPath = path
        };

        var output = new StringBuilder();

        output.AppendLine();
        output.AppendLine(
            "========== EFFECTIVE ACCESS ANALYSIS ==========");

        try
        {
            // 현재 실행 계정의 보안 컨텍스트 확인
            using WindowsIdentity identity =
                WindowsIdentity.GetCurrent();

            var principal = new WindowsPrincipal(identity);

            result.CurrentUser = identity.Name;
            result.UserSid = identity.User?.Value ?? "";
            result.IsSystem = identity.IsSystem;

            result.IsAdministrator = principal.IsInRole(
                WindowsBuiltInRole.Administrator);

            output.AppendLine(
                $"Current User : {result.CurrentUser}");

            output.AppendLine(
                $"User SID     : {result.UserSid}");

            output.AppendLine(
                $"Administrator: {result.IsAdministrator}");

            output.AppendLine(
                $"Is System    : {result.IsSystem}");

            output.AppendLine(
                $"Target Path  : {result.TargetPath}");

            // 관리자 및 SYSTEM 컨텍스트에서는 검사 보류
            if (result.IsAdministrator || result.IsSystem)
            {
                result.Status =
                    EffectiveAccessStatus.StandardUserRequired;

                output.AppendLine(
                    "Status : STANDARD USER CONTEXT REQUIRED");

                output.AppendLine(
                    "Read Access : NOT TESTED");

                output.AppendLine(
                    "Write Access : NOT TESTED");

                result.Evidence = output.ToString();

                return result;
            }

            // 현재 사용자의 파일 읽기 접근 여부 확인
            try
            {
                using var stream = File.Open(
                    path,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);

                result.ReadAccess = FileAccessStatus.Allowed;

                output.AppendLine("Read Access : ALLOWED");
            }
            catch (UnauthorizedAccessException)
            {
                result.ReadAccess = FileAccessStatus.Denied;

                output.AppendLine("Read Access : DENIED");
            }
            catch (Exception ex)
            {
                result.ReadAccess = FileAccessStatus.Unknown;

                output.AppendLine("Read Access : UNKNOWN");
                output.AppendLine($"Reason : {ex.Message}");
            }

            // 파일 내용을 변경하지 않고 쓰기 접근 요청
            try
            {
                using var stream = File.Open(
                    path,
                    FileMode.Open,
                    FileAccess.Write,
                    FileShare.ReadWrite | FileShare.Delete);

                result.WriteAccess = FileAccessStatus.Allowed;

                output.AppendLine("Write Access : ALLOWED");
            }
            catch (UnauthorizedAccessException)
            {
                result.WriteAccess = FileAccessStatus.Denied;

                output.AppendLine("Write Access : DENIED");
            }
            catch (Exception ex)
            {
                result.WriteAccess = FileAccessStatus.Unknown;

                output.AppendLine("Write Access : UNKNOWN");
                output.AppendLine($"Reason : {ex.Message}");
            }

            // 접근 검사 결과가 불명확한 경우 실패로 분류
            if (result.ReadAccess == FileAccessStatus.Unknown ||
                result.WriteAccess == FileAccessStatus.Unknown)
            {
                result.Status = EffectiveAccessStatus.Failed;

                output.AppendLine("Status : INCOMPLETE");
            }
            else
            {
                result.Status = EffectiveAccessStatus.Completed;

                output.AppendLine("Status : COMPLETED");
            }

            output.AppendLine(
                "Note : No file content was modified.");
        }
        catch (Exception ex)
        {
            // 보안 컨텍스트 확인 등 전체 분석 실패 처리
            result.Status = EffectiveAccessStatus.Failed;

            output.AppendLine("Status : FAILED");
            output.AppendLine($"Reason : {ex.Message}");
        }

        result.Evidence = output.ToString();

        return result;
    }
}