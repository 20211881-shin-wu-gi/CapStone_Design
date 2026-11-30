using System;

namespace MSIRiskAnalyzer;

// MSI DefaultDir 문자열 형식 해석 모듈
internal static class MsiDefaultDirParser
{
    // 설치 대상 및 설치 원본 이름 해석
    public static void Parse(MsiDirectoryInfo directory)
    {
        string raw = directory.DefaultDir;

        // 기존 해석 결과 초기화
        directory.TargetShortName = "";
        directory.TargetLongName = "";
        directory.SourceShortName = "";
        directory.SourceLongName = "";
        directory.IsDefaultDirValid = false;
        directory.DefaultDirAnalysisReason = "";

        // 빈 DefaultDir 처리
        if (string.IsNullOrWhiteSpace(raw))
        {
            directory.DefaultDirAnalysisReason =
                "DefaultDir 값이 비어 있습니다.";

            return;
        }

        // 설치 대상과 설치 원본 구분
        string[] parts = raw.Split(':');

        if (parts.Length > 2)
        {
            directory.DefaultDirAnalysisReason =
                "설치 대상 및 원본 구분 형식이 올바르지 않습니다.";

            return;
        }

        string target = parts[0];

        // 원본 이름이 생략되면 대상 이름을 사용
        string source =
            parts.Length == 2 ? parts[1] : target;

        // 설치 대상 이름 해석
        if (!TryParseName(
            target,
            out string targetShort,
            out string targetLong))
        {
            directory.DefaultDirAnalysisReason =
                "설치 대상 이름 형식을 해석할 수 없습니다.";

            return;
        }

        // 설치 원본 이름 해석
        if (!TryParseName(
            source,
            out string sourceShort,
            out string sourceLong))
        {
            directory.DefaultDirAnalysisReason =
                "설치 원본 이름 형식을 해석할 수 없습니다.";

            return;
        }

        // 해석 결과 저장
        directory.TargetShortName = targetShort;
        directory.TargetLongName = targetLong;
        directory.SourceShortName = sourceShort;
        directory.SourceLongName = sourceLong;

        directory.IsDefaultDirValid = true;

        directory.DefaultDirAnalysisReason =
            "DefaultDir 문자열 형식 해석을 완료했습니다.";
    }

    // 짧은 이름과 긴 이름 구분
    private static bool TryParseName(
        string value,
        out string shortName,
        out string longName)
    {
        shortName = "";
        longName = "";

        if (string.IsNullOrWhiteSpace(value))
            return false;

        string[] names = value.Split('|');

        // 하나의 이름만 존재하는 경우
        if (names.Length == 1)
        {
            shortName = names[0];
            return true;
        }

        // 짧은 이름과 긴 이름이 함께 존재하는 경우
        if (names.Length == 2 &&
            !string.IsNullOrWhiteSpace(names[0]) &&
            !string.IsNullOrWhiteSpace(names[1]))
        {
            shortName = names[0];
            longName = names[1];

            return true;
        }

        return false;
    }
}