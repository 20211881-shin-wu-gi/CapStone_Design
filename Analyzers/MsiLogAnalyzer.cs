using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

public sealed class MsiLogResult
{
    public string FilePath { get; set; } = "";
    public string ProductPath { get; set; } = "";
    public string Result { get; set; } = "UNKNOWN";
    public int? ExitCode { get; set; }
    public List<string> Evidence { get; set; } = new();
    public List<string> Actions { get; set; } = new();
    public List<string> Errors { get; set; } = new();
    public List<string> CustomActions { get; set; } = new();
}

public static class MsiLogAnalyzer
{
    public static MsiLogResult Analyze(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException(
                "MSI 로그 파일이 없습니다.", path);

        var result = new MsiLogResult { FilePath = path };

        var evidence = new List<string>();
        const int maxEvidence = 200;

        bool elevatedActionFound = false;
        bool credentialsRequired = false;
        bool elevationPromptDisabled = false;

        foreach (string line in File.ReadLines(path))
        {
            // Windows Installer 로그에 기록된 MSI 원본 경로
            var productMatch = Regex.Match(
                line,
                @"^\s*\*{7}\s*Product:\s*(.+?)\s*$",
                RegexOptions.IgnoreCase);

            if (productMatch.Success)
            {
                string productPath = productMatch.Groups[1].Value.Trim();

                if (productPath.EndsWith(
                    ".msi", StringComparison.OrdinalIgnoreCase))
                {
                    result.ProductPath = productPath;
                }
            }
            var exitMatch = Regex.Match(
                line,
                @"MainEngineThread is returning (\d+)",
                RegexOptions.IgnoreCase);

            if (exitMatch.Success &&
                int.TryParse(exitMatch.Groups[1].Value, out int code))
            {
                result.ExitCode = code;
            }

            if (line.Contains("SECREPAIR:", StringComparison.OrdinalIgnoreCase) &&
                line.Contains("requiring elevation", StringComparison.OrdinalIgnoreCase))
            {
                elevatedActionFound = true;
            }

            if (line.Contains("MSI_LUA:", StringComparison.OrdinalIgnoreCase) &&
                line.Contains("Credential prompt is required", StringComparison.OrdinalIgnoreCase))
            {
                credentialsRequired = true;
            }

            if (line.Contains("MSI_LUA:", StringComparison.OrdinalIgnoreCase) &&
                line.Contains("Elevation prompt disabled", StringComparison.OrdinalIgnoreCase))
            {
                elevationPromptDisabled = true;
            }

            bool isSecurityEvidence =
                line.Contains("SECREPAIR:", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("MSI_LUA:", StringComparison.OrdinalIgnoreCase) ||
                Regex.IsMatch(line, @"(?:오류|Error)\s+1730\b",
                    RegexOptions.IgnoreCase);

            if (isSecurityEvidence && evidence.Count < maxEvidence)
                evidence.Add(line.Trim());

            bool isAction =
                line.Contains("작업 시작", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("작업 끝", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("Action start", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("Action ended", StringComparison.OrdinalIgnoreCase);

            bool isError =
                line.Contains("반환 값 3", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("Return value 3", StringComparison.OrdinalIgnoreCase) ||
                Regex.IsMatch(line, @"\bError\s+(1603|1722|1723)\b",
                    RegexOptions.IgnoreCase);

            bool isCustomAction =
                line.Contains("CustomAction", StringComparison.OrdinalIgnoreCase);

            if (isAction)
                result.Actions.Add(line.Trim());

            if (isError)
                result.Errors.Add(line.Trim());

            if (isCustomAction)
                result.CustomActions.Add(line.Trim());
            bool relevant =
                line.Contains("Action start", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("Action ended", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("작업 시작", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("작업 끝", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("CustomAction", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("Return value 3", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("반환 값 3", StringComparison.OrdinalIgnoreCase) ||
                Regex.IsMatch(line, @"\bError\s+(1603|1722|1723)\b",
                    RegexOptions.IgnoreCase);

            if (relevant && evidence.Count < maxEvidence)
                evidence.Add(line.Trim());
        }

        result.Evidence = evidence;

        result.Result = result.ExitCode switch
        {
            0 => "SUCCESS",
            1603 => "FAILED (1603)",
            null => "UNKNOWN",
            _ => $"EXIT CODE {result.ExitCode}"
        };

        if (result.ExitCode.HasValue &&
            result.ExitCode.Value != 0 &&
            elevatedActionFound &&
            credentialsRequired &&
            elevationPromptDisabled)
        {
            result.Result = "BLOCKED (ELEVATION REQUIRED)";
        }

        return result;
    }
}




