using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace MSIRiskAnalyzer;

// MSI 데이터베이스 공통 조회 모듈
internal static class MsiDatabaseReader
{
    private const uint ErrorSuccess = 0;
    private const uint ErrorMoreData = 234;
    private const uint ErrorNoMoreItems = 259;

    private const int MsiNullInteger = int.MinValue;

    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiOpenDatabaseW")]
    private static extern uint MsiOpenDatabase(
        string path, IntPtr persist, out IntPtr database);

    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiDatabaseOpenViewW")]
    private static extern uint MsiDatabaseOpenView(
        IntPtr database, string query, out IntPtr view);

    [DllImport("msi.dll")]
    private static extern uint MsiViewExecute(
        IntPtr view, IntPtr record);

    [DllImport("msi.dll")]
    private static extern uint MsiViewFetch(
        IntPtr view, out IntPtr record);

    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiRecordGetStringW")]
    private static extern uint MsiRecordGetString(
        IntPtr record, uint field,
        StringBuilder value, ref uint size);

    [DllImport("msi.dll")]
    private static extern int MsiRecordGetInteger(
        IntPtr record, uint field);

    [DllImport("msi.dll")]
    private static extern uint MsiCloseHandle(
        IntPtr handle);

    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiDatabaseIsTablePersistentW")]
    private static extern int MsiDatabaseIsTablePersistent(
        IntPtr database, string tableName);

    // MSI 데이터베이스를 읽기 전용으로 열기
    public static IntPtr OpenDatabase(string path)
    {
        uint status = MsiOpenDatabase(
            path, IntPtr.Zero, out IntPtr database);

        EnsureSuccess(status, "MSI 열기");

        return database;
    }

    // MSI 데이터베이스 핸들 해제
    public static void CloseDatabase(IntPtr database)
    {
        if (database != IntPtr.Zero)
            MsiCloseHandle(database);
    }

    // MSI 테이블의 지속성 상태 확인
    public static int GetTableStatus(
        IntPtr database, string tableName)
    {
        int status = MsiDatabaseIsTablePersistent(
            database, tableName);

        // 0: 임시 테이블
        // 1: 영구 테이블
        // 2: 테이블 미존재
        // 3: 조회 오류
        if (status < 0 || status > 2)
        {
            throw new InvalidOperationException(
                $"MSI 테이블 상태 조회 실패: {tableName}, 상태={status}");
        }

        return status;
    }

    // MSI 테이블 존재 여부 확인
    public static bool TableExists(
        IntPtr database, string tableName)
    {
        int status = GetTableStatus(database, tableName);

        return status == 0 || status == 1;
    }

    // 공통 SQL 조회 및 레코드 변환
    public static List<T> ExecuteQuery<T>(
        IntPtr database,
        string query,
        Func<IntPtr, T> readRecord)
    {
        var results = new List<T>();

        uint status = MsiDatabaseOpenView(
            database, query, out IntPtr view);

        EnsureSuccess(status, $"MSI 쿼리 열기: {query}");

        try
        {
            status = MsiViewExecute(view, IntPtr.Zero);

            EnsureSuccess(status, $"MSI 쿼리 실행: {query}");

            while (true)
            {
                status = MsiViewFetch(
                    view, out IntPtr record);

                if (status == ErrorNoMoreItems)
                    break;

                EnsureSuccess(
                    status, $"MSI 레코드 조회: {query}");

                try
                {
                    results.Add(readRecord(record));
                }
                finally
                {
                    MsiCloseHandle(record);
                }
            }
        }
        finally
        {
            MsiCloseHandle(view);
        }

        return results;
    }

    // 가변 길이 문자열 필드 읽기
    public static string ReadString(
        IntPtr record, uint field)
    {
        uint bufferSize = 256;

        while (true)
        {
            var buffer = new StringBuilder(
                checked((int)bufferSize));

            uint actualSize = bufferSize;

            uint status = MsiRecordGetString(
                record, field, buffer, ref actualSize);

            if (status == ErrorSuccess)
                return buffer.ToString();

            if (status == ErrorMoreData)
            {
                bufferSize = checked(actualSize + 1);
                continue;
            }

            EnsureSuccess(status, $"문자열 필드 읽기: {field}");
        }
    }

    // NULL을 구분하여 정수 필드 읽기
    public static int? ReadInteger(
        IntPtr record, uint field)
    {
        int value = MsiRecordGetInteger(record, field);

        return value == MsiNullInteger
            ? null
            : value;
    }

    // Property 테이블의 속성값 조회
    public static string? ReadProperty(
        IntPtr database, string property)
    {
        if (!TableExists(database, "Property"))
            return null;

        string escapedProperty = property.Replace("'", "''");

        string query =
            "SELECT `Value` FROM `Property` " +
            $"WHERE `Property`='{escapedProperty}'";

        var values = ExecuteQuery(
            database,
            query,
            record => ReadString(record, 1));

        return values.Count > 0 ? values[0] : null;
    }

    // Windows Installer API 오류 처리
    private static void EnsureSuccess(
        uint status, string operation)
    {
        if (status != ErrorSuccess)
        {
            throw new InvalidOperationException(
                $"{operation} 실패: {status}");
        }
    }
}
