using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI Directory 테이블 분석 담당
public static class MsiDirectoryAnalyzer
{
    // MSI Directory 테이블의 전체 레코드 조회
    public static List<MsiDirectoryInfo> Read(
        IntPtr database)
    {
        // Directory 테이블이 존재하지 않는 경우
        if (!MsiDatabaseReader.TableExists(
            database, "Directory"))
        {
            return new List<MsiDirectoryInfo>();
        }

        // 디렉터리 원본 정보 조회
        const string query =
            "SELECT `Directory`, `Directory_Parent`, " +
            "`DefaultDir` FROM `Directory`";

        // 공통 데이터베이스 모듈을 이용하여 레코드 변환
        List<MsiDirectoryInfo> directories =
            MsiDatabaseReader.ExecuteQuery(
                database,
                query,
                record => new MsiDirectoryInfo
                {
                    Directory =
                        MsiDatabaseReader.ReadString(record, 1),

                    ParentDirectory =
                        MsiDatabaseReader.ReadString(record, 2),

                    DefaultDir =
                        MsiDatabaseReader.ReadString(record, 3)
                });

        // 개별 디렉터리의 DefaultDir 형식 해석
        foreach (MsiDirectoryInfo directory in directories)
        {
            MsiDefaultDirParser.Parse(directory);
        }

        // 전체 디렉터리의 계층 구조 분석
        MsiDirectoryHierarchyAnalyzer.Analyze(directories);

        // Windows 환경을 기준으로 예상 설치 경로 해석
        MsiDirectoryPathResolver.Analyze(directories);

        return directories;
    }
}