using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI FileName 문자열 분석 담당
public static class MsiFileNameParser
{
    // Windows 파일명에 사용할 수 없는 문자
    private static readonly char[] InvalidCharacters =
    {
        '<', '>', ':', '"', '/', '\\', '|', '?', '*'
    };

    // Windows에서 사용할 수 없는 예약 파일명
    private static readonly HashSet<string> ReservedNames =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3",
            "COM4", "COM5", "COM6",
            "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3",
            "LPT4", "LPT5", "LPT6",
            "LPT7", "LPT8", "LPT9",
            "COM\u00B9", "COM\u00B2", "COM\u00B3",
            "LPT\u00B9", "LPT\u00B2", "LPT\u00B3"
        };

    // FileName 원본 문자열 분석
    public static void Parse(MsiFileInfo file)
    {
        // 이전 분석 결과 초기화
        file.ShortFileName = "";
        file.LongFileName = "";
        file.FileNameStatus = "NOT ANALYZED";
        file.FileNameAnalysisReason = "";

        string raw = file.FileName;

        // 파일명 누락 검사
        if (string.IsNullOrWhiteSpace(raw))
        {
            file.FileNameStatus = "INVALID FORMAT";
            file.FileNameAnalysisReason =
                "FileName 문자열이 존재하지 않습니다.";
            return;
        }

        // 짧은 파일명과 긴 파일명 분리
        string[] parts = raw.Split('|');

        if (parts.Length > 2)
        {
            file.FileNameStatus = "INVALID FORMAT";
            file.FileNameAnalysisReason =
                "파일명 구분자(|)가 두 개 이상 존재합니다.";
            return;
        }

        if (string.IsNullOrWhiteSpace(parts[0]) ||
            (parts.Length == 2 &&
             string.IsNullOrWhiteSpace(parts[1])))
        {
            file.FileNameStatus = "INVALID FORMAT";
            file.FileNameAnalysisReason =
                "짧은 파일명 또는 긴 파일명이 누락되었습니다.";
            return;
        }

        // 짧은 파일명 검사
        string shortName = parts[0];

        if (!IsSupportedFileName(shortName, out string reason))
        {
            file.FileNameStatus = "UNSUPPORTED";
            file.FileNameAnalysisReason =
                $"짧은 파일명 분석 실패: {reason}";
            return;
        }

        // 긴 파일명 검사
        string longName =
            parts.Length == 2 ? parts[1] : "";

        if (parts.Length == 2 &&
            !IsSupportedFileName(longName, out reason))
        {
            file.FileNameStatus = "UNSUPPORTED";
            file.FileNameAnalysisReason =
                $"긴 파일명 분석 실패: {reason}";
            return;
        }

        // 정상적으로 해석된 파일명만 모델에 저장
        file.ShortFileName = shortName;
        file.LongFileName = longName;

        file.FileNameStatus = "PARSED";

        file.FileNameAnalysisReason =
            parts.Length == 2
                ? "짧은 파일명과 긴 파일명을 분리했습니다."
                : "단일 파일명 형식을 해석했습니다.";
    }

    // 예상 경로 계산에 사용할 수 있는 파일명인지 검사
    private static bool IsSupportedFileName(
        string name,
        out string reason)
    {
        reason = "";

        // 현재 및 상위 디렉터리 참조 차단
        if (name == "." || name == "..")
        {
            reason =
                "현재 또는 상위 디렉터리 참조는 지원하지 않습니다.";
            return false;
        }

        // 경로 구분자 및 금지 문자 검사
        if (name.IndexOfAny(InvalidCharacters) >= 0)
        {
            reason =
                "경로 구분자 또는 Windows 파일명 금지 문자가 포함되어 있습니다.";
            return false;
        }

        // 제어 문자 검사
        foreach (char character in name)
        {
            if (char.IsControl(character))
            {
                reason =
                    "파일명에 제어 문자가 포함되어 있습니다.";
                return false;
            }
        }

        // 끝 공백 및 마침표 검사
        if (name.EndsWith(" ", StringComparison.Ordinal) ||
            name.EndsWith(".", StringComparison.Ordinal))
        {
            reason =
                "파일명 끝의 공백 또는 마침표는 지원하지 않습니다.";
            return false;
        }

        // 확장자를 제외한 Windows 예약 이름 검사
        int dotIndex = name.IndexOf('.');

        string baseName =
            dotIndex >= 0
                ? name.Substring(0, dotIndex)
                : name;

        if (ReservedNames.Contains(baseName.TrimEnd(' ')))
        {
            reason =
                "Windows 예약 파일명은 지원하지 않습니다.";
            return false;
        }

        // 일반적인 Windows 파일명 길이 제한 검사
        if (name.Length > 255)
        {
            reason =
                "파일명이 지원하는 최대 길이를 초과했습니다.";
            return false;
        }

        return true;
    }
}
