using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI File 테이블 분석 담당
public static class MsiFileAnalyzer
{
    // MSI File 테이블의 전체 레코드 조회
    public static List<MsiFileInfo> Read(
        IntPtr database,
        List<MsiComponentInfo>? components = null)
    {
        // File 테이블이 존재하지 않는 경우
        if (!MsiDatabaseReader.TableExists(
            database, "File"))
        {
            var emptyFiles = new List<MsiFileInfo>();

            MsiComponentKeyPathAnalyzer.Analyze(
                components,
                emptyFiles);

            return emptyFiles;
        }

        // File 테이블의 원본 정보 조회
        const string query =
            "SELECT `File`, `Component_`, " +
            "`FileName`, `FileSize`, " +
            "`Version`, `Language`, " +
            "`Attributes`, `Sequence` FROM `File`";

        // 공통 데이터베이스 모듈을 이용하여 레코드 변환
        List<MsiFileInfo> files =
            MsiDatabaseReader.ExecuteQuery(
                database,
                query,
                record => new MsiFileInfo
                {
                    File =
                        MsiDatabaseReader.ReadString(record, 1),

                    ComponentKey =
                        MsiDatabaseReader.ReadString(record, 2),

                    FileName =
                        MsiDatabaseReader.ReadString(record, 3),

                    FileSize =
                        MsiDatabaseReader.ReadInteger(record, 4),

                    Version =
                        MsiDatabaseReader.ReadString(record, 5),

                    Language =
                        MsiDatabaseReader.ReadString(record, 6),

                    Attributes =
                        MsiDatabaseReader.ReadInteger(record, 7),

                    Sequence =
                        MsiDatabaseReader.ReadInteger(record, 8)
                });

        // 수집된 File 레코드 반환
        // 각 File 레코드의 파일명 형식 분석
        foreach (MsiFileInfo file in files)
        {
            MsiFileNameParser.Parse(file);

            // File Attributes 비트 플래그 분석
            MsiFileAttributeAnalyzer.Analyze(file);
        }

        // 기존 Component 분석 결과를 재사용하여 참조 관계 분석
        MsiFileComponentAnalyzer.Analyze(
            files,
            components);

        // File의 예상 설치 파일 전체 경로 계산
        MsiFilePathResolver.Analyze(files);

        // Component의 FILE KeyPath 참조 무결성 검증
        MsiComponentKeyPathAnalyzer.Analyze(
            components,
            files);

        return files;
    }
}
