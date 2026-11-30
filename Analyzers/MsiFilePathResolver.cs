using System;
using System.IO;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI File 예상 설치 경로 분석 담당
public static class MsiFilePathResolver
{
    // 전체 File 레코드의 예상 설치 경로 분석
    public static void Analyze(List<MsiFileInfo> files)
    {
        foreach (MsiFileInfo file in files)
        {
            AnalyzePath(file);
        }
    }

    // 개별 File의 예상 설치 경로 분석
    private static void AnalyzePath(MsiFileInfo file)
    {
        // 이전 경로 분석 결과 초기화
        file.TargetPathStatus = "NOT ANALYZED";
        file.EstimatedTargetPath = "";
        file.TargetPathAnalysisReason = "";

        // 실제 설치 경로는 실행 시점 검증 필요
        file.RuntimePathVerificationRequired = true;

        // Component 분석 결과를 사용할 수 없는 경우
        if (file.ComponentReferenceStatus == "NOT ANALYZED")
        {
            SetResult(
                file,
                "NOT ANALYZED",
                "Component 참조 관계가 분석되지 않았습니다.");

            return;
        }

        // 유효하지 않은 Component 참조 관계
        if (file.ComponentReferenceStatus != "RESOLVED")
        {
            SetResult(
                file,
                "INVALID",
                "유효한 Component 참조 관계가 필요합니다. " +
                $"상태: {file.ComponentReferenceStatus}");

            return;
        }

        // Directory 분석 결과를 사용할 수 없는 경우
        if (file.DirectoryReferenceStatus == "NOT ANALYZED")
        {
            SetResult(
                file,
                "NOT ANALYZED",
                "Directory 참조 관계가 분석되지 않았습니다.");

            return;
        }

        // 유효하지 않은 Directory 참조 관계
        if (file.DirectoryReferenceStatus != "RESOLVED")
        {
            SetResult(
                file,
                "INVALID",
                "유효한 Directory 참조 관계가 필요합니다. " +
                $"상태: {file.DirectoryReferenceStatus}");

            return;
        }

        // 잘못된 FileName 문자열 형식
        if (file.FileNameStatus == "INVALID FORMAT")
        {
            SetResult(
                file,
                "INVALID",
                file.FileNameAnalysisReason);

            return;
        }

        // 지원하지 않는 FileName 형식
        if (file.FileNameStatus == "UNSUPPORTED")
        {
            SetResult(
                file,
                "UNSUPPORTED",
                file.FileNameAnalysisReason);

            return;
        }

        // FileName 분석 결과를 사용할 수 없는 경우
        if (file.FileNameStatus != "PARSED")
        {
            SetResult(
                file,
                "NOT ANALYZED",
                "FileName 분석 결과를 사용할 수 없습니다.");

            return;
        }

        // 기존 Component의 설치 디렉터리 상태 확인
        switch (file.TargetDirectoryStatus)
        {
            case "ESTIMATED":
                break;

            case "RUNTIME REQUIRED":

                SetResult(
                    file,
                    "RUNTIME REQUIRED",
                    "실제 설치 디렉터리는 설치 실행 시점의 정보가 필요합니다.");

                return;

            case "INVALID":

                SetResult(
                    file,
                    "INVALID",
                    "연결된 예상 설치 디렉터리가 유효하지 않습니다.");

                return;

            case "UNSUPPORTED":

                SetResult(
                    file,
                    "UNSUPPORTED",
                    "연결된 설치 디렉터리의 경로 형식을 지원하지 않습니다.");

                return;

            default:

                SetResult(
                    file,
                    "NOT ANALYZED",
                    "설치 디렉터리 분석 결과를 사용할 수 없습니다.");

                return;
        }

        // 예상 설치 디렉터리 누락 검사
        if (string.IsNullOrWhiteSpace(
            file.EstimatedTargetDirectory))
        {
            SetResult(
                file,
                "INVALID",
                "예상 설치 디렉터리 경로가 누락되었습니다.");

            return;
        }

        // 예상 설치 파일명 누락 검사
        if (string.IsNullOrWhiteSpace(
            file.TargetFileName))
        {
            SetResult(
                file,
                "INVALID",
                "예상 설치 파일명이 누락되었습니다.");

            return;
        }

        try
        {
            // 완전한 절대 경로인지 확인
            if (!Path.IsPathFullyQualified(
                file.EstimatedTargetDirectory))
            {
                SetResult(
                    file,
                    "INVALID",
                    "예상 설치 디렉터리가 완전한 절대 경로가 아닙니다.");

                return;
            }

            // 절대 경로 또는 경로 구분자가 포함된 파일명 차단
            if (Path.IsPathRooted(file.TargetFileName) ||
                file.TargetFileName.IndexOfAny(
                    new[] { '\\', '/', ':' }) >= 0 ||
                file.TargetFileName == "." ||
                file.TargetFileName == "..")
            {
                SetResult(
                    file,
                    "UNSUPPORTED",
                    "예상 설치 파일명에 지원하지 않는 경로 요소가 포함되어 있습니다.");

                return;
            }

            // 예상 설치 디렉터리 정규화
            string directoryPath =
                Path.TrimEndingDirectorySeparator(
                    Path.GetFullPath(
                        file.EstimatedTargetDirectory));

            // 예상 설치 디렉터리와 파일명 결합
            string combinedPath =
                Path.GetFullPath(
                    Path.Combine(
                        directoryPath,
                        file.TargetFileName));

            // 결합된 파일 경로의 부모 디렉터리 확인
            string? parentDirectory =
                Path.GetDirectoryName(combinedPath);

            // 예상 설치 디렉터리를 벗어나는 경로 차단
            if (string.IsNullOrEmpty(parentDirectory) ||
                !string.Equals(
                    Path.TrimEndingDirectorySeparator(
                        parentDirectory),
                    directoryPath,
                    StringComparison.OrdinalIgnoreCase))
            {
                SetResult(
                    file,
                    "INVALID",
                    "계산된 파일 경로가 예상 설치 디렉터리와 일치하지 않습니다.");

                return;
            }

            // 예상 설치 파일 경로 계산 완료
            file.EstimatedTargetPath = combinedPath;

            file.TargetPathStatus = "ESTIMATED";

            file.TargetPathAnalysisReason =
                "Component의 예상 설치 디렉터리와 " +
                "분석된 FileName을 결합하여 " +
                "예상 설치 파일 경로를 계산했습니다.";
        }
        catch (Exception ex) when (
            ex is ArgumentException ||
            ex is NotSupportedException ||
            ex is IOException)
        {
            // 경로 형식 및 계산 오류 처리
            SetResult(
                file,
                "INVALID",
                $"예상 설치 파일 경로 계산 실패: {ex.Message}");
        }
    }

    // 경로 분석 실패 또는 미확정 상태 기록
    private static void SetResult(
        MsiFileInfo file,
        string status,
        string reason)
    {
        file.TargetPathStatus = status;
        file.EstimatedTargetPath = "";
        file.TargetPathAnalysisReason = reason;
        file.RuntimePathVerificationRequired = true;
    }
}
