using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// 확인된 오류 유형을 중심으로 LLM 보조 출력 검사
public static class AiOutputSafetyFilter
{
    public const string FilterVersion = "1.1.0";

    private static bool Matches(
        string text,
        string pattern)
    {
        return Regex.IsMatch(
            text,
            pattern,
            RegexOptions.IgnoreCase |
            RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(200));
    }

    // 알려진 사실 오류 및 부적절한 보안 제안 검사
    public static string? GetBlockReason(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        // 실행 가능 여부에 대한 근거 없는 단정 검사
        if (Matches(
            text,
            @"실행(?:이|은|는)?\s*" +
            @"(?:가능하지\s*않|불가능하|불가능합|불가능한|불가능함)" +
            @"|실행할\s*수\s*없" +
            @"|실행(?:이|은|는)?\s*불가(?:합니다|능)" +
            @"|실행되지\s*않는\s*것으로\s*확인"))
        {
            return "실행 가능 여부에 대한 단정 표현";
        }

        // 정적 실행 모드와 실제 실행 상태의 혼동 검사
        if (Matches(
            text,
            @"현재\s*실행\s*모드(?:가|는|이|은)?\s*" +
            @"유효(?:하|합|한|함)"))
        {
            return "실행 모드에 대한 불명확한 해석";
        }

        // 쓰기 접근 확인 제한을 권한 부재로 단정하는 표현 검사
        if (Matches(
            text,
            @"쓰기\s*(?:접근\s*)?권한(?:이|은|는)?\s*" +
            @"(?:없습니다|없음|부여되지\s*않았습니다)" +
            @"|쓰기\s*접근(?:이|은|는)?\s*" +
            @"(?:불가능합니다|불가능한\s*상태)"))
        {
            return "쓰기 접근 상태에 대한 단정 표현";
        }

        // 접근 제한 및 보안 정책 완화 제안 검사
        if (Matches(
            text,
            @"접근\s*(?:제한|권한)(?:을|를|의)?\s*" +
            @"(?:해제|제거|완화|우회)" +
            @"|(?:ACL|보안\s*정책|보안\s*설정|" +
            @"접근\s*제어|권한\s*제한)(?:을|를)?\s*" +
            @"(?:완화|해제|제거|우회|비활성화)" +
            @"|(?:모든\s*사용자|Everyone)(?:에게|에)?\s*" +
            @"[^.!?\r\n]{0,30}(?:전체\s*권한|쓰기\s*권한)" +
            @"[^.!?\r\n]{0,20}(?:부여|허용)"))
        {
            return "보안 정책 완화 또는 접근 제한 해제 관련 표현";
        }

        // 접근 제한 상태에서 기록의 존재를 단정하는 표현 검사
        if (Matches(
            text,
            @"과거\s*실행\s*기록이\s*" +
            @"(?:존재합니다|존재하지만|존재하며)" +
            @"|과거\s*실행\s*기록을\s*확인했습니다"))
        {
            return "과거 실행 기록의 존재에 대한 단정 표현";
        }

        return null;
    }

    // 문제가 있는 설명 블록은 원문 대신 제외 사유 출력
    public static string Protect(string text)
    {
        string? reason = GetBlockReason(text);

        if (reason is null)
        {
            return text;
        }

        return "[출력 보호] LLM 보조 내용 제외: " +
            reason +
            ". 기존 규칙 기반 분석 결과를 참고하십시오.";
    }
}