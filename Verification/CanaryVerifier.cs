using System;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

public sealed class CanaryVerificationResult
{
    public bool Verified { get; set; }
    public string Status { get; set; } = "NOT VERIFIED";
    public string Reason { get; set; } = "";
    public string ExecutionUser { get; set; } = "";
    public string ExecutionTime { get; set; } = "";
    public string ScriptPath { get; set; } = "";
}

public static class CanaryVerifier
{
    public static CanaryVerificationResult Verify(
        string msiPath,
        string customActionTarget,
        string evidencePath,
        string installLogPath)
    {
        var result = new CanaryVerificationResult();

        try
        {
            // 파일 존재 여부와 접근 권한 부족을 구분하기 위해 실제 읽기 권한으로 파일 열기 수행
            using (File.OpenRead(msiPath))
            {
            }

            using (File.OpenRead(evidencePath))
            {
            }

            using (File.OpenRead(installLogPath))
            {
            }

            using var document = JsonDocument.Parse(
                File.ReadAllText(evidencePath));

            var root = document.RootElement;

            bool executed =
                root.TryGetProperty("executed", out var executedElement) &&
                executedElement.ValueKind == JsonValueKind.True;

            string user = GetString(root, "execution_user");
            string time = GetString(root, "execution_time");
            string scriptPath = GetString(root, "script_path");

            result.ExecutionUser = user;
            result.ExecutionTime = time;
            result.ScriptPath = scriptPath;

            if (!executed)
                return Fail(result, "Canary 실행 증거가 유효하지 않습니다.");

            if (!string.Equals(
                user, @"NT AUTHORITY\SYSTEM",
                StringComparison.OrdinalIgnoreCase))
                return Fail(result, "SYSTEM 실행 계정이 확인되지 않았습니다.");

            if (!DateTime.TryParse(
                time, CultureInfo.InvariantCulture,
                DateTimeStyles.None, out DateTime executionTime))
                return Fail(result, "Canary 실행 시각을 해석할 수 없습니다.");

            var match = Regex.Match(
                customActionTarget,
                @"(?:^|\s)-File\s+(?:""([^""]+\.ps1)""|'([^']+\.ps1)'|(\S+\.ps1))",
                RegexOptions.IgnoreCase);

            if (!match.Success)
                return Fail(result, "CustomAction 스크립트 경로가 없습니다.");

            string expectedPath = GetPath(match.Groups[1].Success
                ? match.Groups[1].Value
                : match.Groups[2].Success
                    ? match.Groups[2].Value
                    : match.Groups[3].Value);

            if (!PathsEqual(expectedPath, scriptPath))
                return Fail(result, "CustomAction과 증거의 스크립트 경로가 다릅니다.");

            string log = File.ReadAllText(installLogPath);

            string fullMsiPath = Path.GetFullPath(msiPath);

            var productLines = Regex.Matches(
                log,
                @"(?im)^\s*\*{7}\s*Product:\s*(.+?)\s*$");

            bool msiPathMatched = false;

            foreach (Match item in productLines)
            {
                if (PathsEqual(fullMsiPath, item.Groups[1].Value.Trim()))
                {
                    msiPathMatched = true;
                    break;
                }
            }

            if (!msiPathMatched)
                return Fail(result, "설치 로그의 MSI 경로가 일치하지 않습니다.");

            string msiProductCode = MsiIdentityReader.GetProductCode(msiPath);

            var codeMatch = Regex.Match(
                log,
                @"ProductKey=\{(?<code>[0-9A-Fa-f-]{36})\}",
                RegexOptions.IgnoreCase);

            if (!codeMatch.Success ||
                !Guid.TryParse(msiProductCode, out Guid msiGuid) ||
                !Guid.TryParse(codeMatch.Groups["code"].Value, out Guid logGuid) ||
                msiGuid != logGuid)
                return Fail(result, "MSI ProductCode가 일치하지 않습니다.");

            var actionMatch = Regex.Match(
                log,
                @"(?im)^\s*MSI .*?\[(?<time>\d{2}:\d{2}:\d{2}(?:[:.]\d{3})?)\]:\s*Doing action:\s*RunPrivilegeCanary\s*$");

            if (!actionMatch.Success)
                return Fail(result, "설치 로그에서 CustomAction 시작 기록을 찾지 못했습니다.");

            bool actionSucceeded =
                Regex.IsMatch(
                    log,
                    @"(?im)^\s*작업 끝\s+\d{2}:\d{2}:\d{2}:\s*RunPrivilegeCanary\.\s*반환 값 1\.\s*$") ||
                Regex.IsMatch(
                    log,
                    @"(?im)^\s*Action ended.*RunPrivilegeCanary.*Return value 1\s*$");

            if (!actionSucceeded)
                return Fail(result, "CustomAction 성공 기록이 없습니다.");

            var clock = Regex.Match(
                actionMatch.Groups["time"].Value,
                @"^(?<h>\d{2}):(?<m>\d{2}):(?<s>\d{2})(?:[:.](?<ms>\d{3}))?$");

            if (!clock.Success)
                return Fail(result, "MSI 작업 시각을 해석할 수 없습니다.");

            var actionTime = new TimeSpan(
                0,
                int.Parse(clock.Groups["h"].Value),
                int.Parse(clock.Groups["m"].Value),
                int.Parse(clock.Groups["s"].Value),
                clock.Groups["ms"].Success
                    ? int.Parse(clock.Groups["ms"].Value)
                    : 0);

            DateTime loggedActionTime =
                executionTime.Date.Add(actionTime);

            if (Math.Abs(
                (loggedActionTime - executionTime).TotalMinutes) > 2)
                return Fail(result, "MSI 작업과 Canary 실행 시각이 일치하지 않습니다.");

            if (Math.Abs(
                (File.GetLastWriteTime(evidencePath) -
                 executionTime).TotalMinutes) > 10)
                return Fail(result, "증거 파일 시각이 Canary 실행 시각과 일치하지 않습니다.");

            if (Math.Abs(
                (File.GetLastWriteTime(installLogPath) -
                 executionTime).TotalMinutes) > 10)
                return Fail(result, "설치 로그가 실행 증거와 시간상 일치하지 않습니다.");

            result.Verified = true;
            result.Status = "EXECUTION VERIFIED";
            result.Reason =
                "MSI 경로, ProductCode, CustomAction 성공 기록, " +
                "SYSTEM 실행 증거 및 실행 시각이 검증 조건과 일치합니다.";

            return result;
        }
        catch (UnauthorizedAccessException ex)
        {
            result.Verified = false;
            result.Status = "ACCESS RESTRICTED";
            result.Reason = "증거 파일 접근 권한이 부족합니다: " + ex.Message;
            return result;
        }
        catch (FileNotFoundException ex)
        {
            return Fail(result, "검증 파일이 없습니다: " + ex.Message);
        }
        catch (DirectoryNotFoundException ex)
        {
            return Fail(result, "검증 디렉터리가 없습니다: " + ex.Message);
        }
        catch (Exception ex)
        {
            result.Verified = false;
            result.Status = "VERIFICATION ERROR";
            result.Reason = "검증 처리 오류: " + ex.Message;
            return result;
        }
    }

    private static CanaryVerificationResult Fail(
        CanaryVerificationResult result, string reason)
    {
        result.Verified = false;
        result.Status = "NOT VERIFIED";
        result.Reason = reason;
        return result;
    }

    private static string GetString(
        JsonElement root, string propertyName)
    {
        return root.TryGetProperty(propertyName, out var element) &&
               element.ValueKind == JsonValueKind.String
            ? element.GetString() ?? ""
            : "";
    }

    private static string GetPath(string path)
    {
        return Path.GetFullPath(path.Trim());
    }

    private static bool PathsEqual(string first, string second)
    {
        try
        {
            return string.Equals(
                GetPath(first), GetPath(second),
                StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }
}
