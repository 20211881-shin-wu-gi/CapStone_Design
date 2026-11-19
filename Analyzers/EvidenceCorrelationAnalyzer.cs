
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// 증거 연계 분석 결과
public sealed class EvidenceCorrelationResult
{
    public string Status { get; set; } = "NOT CORRELATED";
    public bool Correlated { get; set; }
    public string Reason { get; set; } = "";
    public List<string> Evidence { get; set; } = new();
}

public static class EvidenceCorrelationAnalyzer
{
    public static EvidenceCorrelationResult Analyze(
        CanaryVerificationResult canary,
        MsiLogResult msiLog,
        List<SysmonProcessEvent> sysmonEvents)
    {
        var result = new EvidenceCorrelationResult();

        // 기존 Canary 및 MSI 로그 검증 결과 확인
        if (!canary.Verified)
        {
            result.Reason = "Canary 실행 증거가 검증되지 않았습니다.";
            return result;
        }

        if (msiLog.Result != "SUCCESS")
        {
            result.Reason = "MSI 설치 성공이 확인되지 않았습니다.";
            return result;
        }

        if (!DateTime.TryParse(
            canary.ExecutionTime, out DateTime executionTime))
        {
            result.Reason = "Canary 실행 시각을 해석할 수 없습니다.";
            return result;
        }

        result.Evidence.Add(
            $"Canary 실행 계정: {canary.ExecutionUser}");
        result.Evidence.Add(
            $"Canary 실행 시각: {executionTime:yyyy-MM-dd HH:mm:ss}");
        result.Evidence.Add(
            $"MSI 로그 결과: {msiLog.Result}");

        // 실행 시각과 SYSTEM 계정을 기준으로 후보 이벤트 검색
        var candidates = sysmonEvents.Where(e =>
            e.User.Equals(
                @"NT AUTHORITY\SYSTEM",
                StringComparison.OrdinalIgnoreCase) &&
            Math.Abs(
                (e.Timestamp - executionTime).TotalMinutes) <= 2
        ).ToList();

        var powershellEvents = candidates.Where(e =>
            e.Image.EndsWith(
                @"\powershell.exe",
                StringComparison.OrdinalIgnoreCase)).ToList();

        var msiexecEvents = candidates.Where(e =>
            e.Image.EndsWith(
                @"\msiexec.exe",
                StringComparison.OrdinalIgnoreCase)).ToList();

        // PowerShell 명령줄의 -File 스크립트 경로 추출
        foreach (var powershell in powershellEvents)
        {
            var match = Regex.Match(
                powershell.CommandLine,
                @"(?:^|\s)-File\s+(?:""([^""]+\.ps1)""|'([^']+\.ps1)'|(\S+\.ps1))",
                RegexOptions.IgnoreCase);

            if (!match.Success)
                continue;

            string scriptPath = match.Groups[1].Success
                ? match.Groups[1].Value
                : match.Groups[2].Success
                    ? match.Groups[2].Value
                    : match.Groups[3].Value;

            if (!PathsEqual(scriptPath, canary.ScriptPath))
                continue;

            // ParentProcessGuid로 실제 부모 msiexec 프로세스 확인
            var parent = msiexecEvents.FirstOrDefault(e =>
                !string.IsNullOrWhiteSpace(e.ProcessGuid) &&
                string.Equals(
                    e.ProcessGuid,
                    powershell.ParentProcessGuid,
                    StringComparison.OrdinalIgnoreCase));

            if (parent == null)
                continue;

            result.Correlated = true;
            result.Status = "PROCESS CHAIN VERIFIED";
            result.Reason =
                "Canary 실행 증거, MSI 설치 로그, SYSTEM PowerShell의 " +
                "스크립트 경로 및 부모 msiexec 프로세스 GUID가 일치합니다. " +
                "관리자 승인 설치 과정의 고권한 실행 경로가 확인되었습니다.";

            result.Evidence.Add(
                $"PowerShell 명령줄: {powershell.CommandLine}");
            result.Evidence.Add(
                $"PowerShell ProcessGuid: {powershell.ProcessGuid}");
            result.Evidence.Add(
                $"PowerShell ParentGuid: {powershell.ParentProcessGuid}");
            result.Evidence.Add(
                $"msiexec ProcessGuid: {parent.ProcessGuid}");
            result.Evidence.Add(
                $"부모 프로세스: {parent.Image}");

            return result;
        }

        // 직접적인 프로세스 관계를 확인하지 못한 경우
        if (candidates.Count > 0)
        {
            result.Correlated = true;
            result.Status = "TEMPORAL CORRELATION";
            result.Reason =
                "동일 시간대 SYSTEM 프로세스 실행은 확인되었으나, " +
                "Canary 스크립트 경로와 부모 프로세스 관계는 검증되지 않았습니다.";
        }
        else
        {
            result.Status = "PARTIALLY CORRELATED";
            result.Reason =
                "Canary 및 MSI 로그는 검증되었으나, " +
                "관련 Sysmon 이벤트가 확인되지 않았습니다.";
        }

        return result;
    }

    // Windows 파일 경로를 대소문자 구분 없이 비교
    private static bool PathsEqual(string first, string second)
    {
        try
        {
            return string.Equals(
                Path.GetFullPath(first.Trim()),
                Path.GetFullPath(second.Trim()),
                StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }
}
