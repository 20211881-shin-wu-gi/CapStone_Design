# CapStone_Design

## MSI Security Analyzer

**Windows MSI Installation and Repair Privilege Escalation Risk Analyzer**

Windows MSI 설치·복구 과정의 권한상승 위험 검증 시스템

![Platform](https://img.shields.io/badge/Platform-Windows-blue)
![Language](https://img.shields.io/badge/Language-C%23-512BD4)
![Framework](https://img.shields.io/badge/.NET-10.0-512BD4)
![UI](https://img.shields.io/badge/UI-WinForms-blue)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

---

## 1. 프로젝트 개요

MSI Security Analyzer는 Windows Installer(MSI)의 설치 및 복구 과정에서 발생할 수 있는 잠재적 권한상승 위험을 분석하는 Windows 기반 보안 분석 시스템이다.

일반 Windows PC에서 MSI 내부의 CustomAction 정보와 파일 시스템의 접근 제어 목록(ACL)을 분석하여 고권한 실행 후보와 일반 사용자의 접근 가능성을 확인한다.

기본 정적 분석은 VirtualBox, Canary 또는 Sysmon 설치를 요구하지 않는다. Sysmon 이벤트 조회와 설치·복구 로그 비교는 사용자가 선택하는 보조 기능이며, 실험용 Canary 검증 코드는 일반 분석 흐름과 분리한다.

분석 결과는 GUI를 통해 제공하며, HTML 및 TXT 형식의 보안 분석 보고서로 저장할 수 있다.

## 2. 개발 배경 및 목적

Windows Installer는 소프트웨어 설치, 복구 및 제거 과정에서 높은 권한으로 특정 작업을 수행할 수 있다.

이러한 과정에서 고권한으로 실행되는 파일이나 관련 디렉터리에 부적절한 접근 권한이 설정되어 있다면 잠재적인 보안 위험이 발생할 수 있다.

본 프로젝트는 다음을 목적으로 한다.

- MSI 내부 CustomAction 정보 분석
- 고권한 실행 가능성이 있는 작업 식별
- 대상 파일 및 디렉터리의 ACL 분석
- 현재 실행 사용자 기준 실제 파일 접근 권한 검사
- 선택적으로 확보한 시스템 로그 기반 실행 관측 증거 분석
- 분석 결과와 판단 근거를 포함한 보안 보고서 생성
- 소프트웨어 배포 전 잠재적 보안 위험 검토 지원

## 3. 주요 기능

### 3.1 MSI 정적 분석

- MSI 제품명, 버전 및 제조사 정보 추출
- CustomAction 테이블 분석
- CustomAction 이름, 유형, Source, Target 및 실행 조건 확인
- 고권한 실행 후보 식별
- 지원되는 실행 명령에서 대상 스크립트 경로 추출

### 3.2 ACL 기반 위험 분석

- 대상 파일의 접근 제어 목록 분석
- 직접 부모 디렉터리 및 상위 디렉터리 권한 분석
- 일반 사용자 관련 보안 식별자(SID) 확인
- Allow 및 Deny 권한 규칙 분석
- Generic Access Rights 매핑
- Inherit Only 권한 규칙 필터링
- 파일 수정, 삭제 및 권한 변경 관련 권한 구분
- 파일 위험과 디렉터리 위험의 분리 분석

### 3.3 실제 사용자 접근 권한 검사

- 현재 실행 사용자 및 SID 확인
- 관리자 및 SYSTEM 실행 컨텍스트 확인
- 현재 사용자 기준 파일 읽기 접근 검사
- 현재 사용자 기준 파일 쓰기 접근 검사
- 파일 내용을 변경하지 않는 접근 요청 방식 적용
- 관리자 및 SYSTEM 컨텍스트에서 검사 보류
- 독립적인 파일 접근 권한 검사 기능 제공
- 접근 검사 결과의 구조화 및 상태 관리

### 3.4 종합 보안 분석

- ACL 기반 최초 위험 판정 보존
- 실제 사용자 접근 검사 결과 연계
- ACL 분석 결과와 실제 접근 결과 비교
- 사용자별 접근 검사 결과 구분
- 위험 판정 근거 및 권장 조치 제공
- 분석 범위 및 한계 명시

현재 종합 분석은 두 분석 결과를 연계하여 판단 근거를 제공하며, 실제 접근 검사 결과만으로 기존 위험 등급을 자동 변경하지 않는다.

### 3.5 MSI 로그 분석

- Windows Installer 상세 로그 분석
- MSI 파일 및 ProductCode 기반 로그 연관성 확인
- 설치 및 복구 성공 여부 확인
- 오류 및 권한 상승 요구 관련 메시지 분석
- 분석 대상 MSI와 일치하지 않는 로그 구분

### 3.6 선택적 Sysmon 이벤트 분석

- 사용자가 Sysmon 이벤트 조회를 선택한 경우에만 실행
- Sysmon Event ID 기반 프로세스 생성 이벤트 분석
- 프로세스 실행 계정 및 무결성 수준 확인
- 프로세스 실행 명령줄 분석
- ProcessGuid 및 ParentProcessGuid 확인
- Sysmon 미설치 또는 로그 접근 제한 시 상태와 원인 표시
- 기본 MSI 정적 분석은 Sysmon 설치 여부와 독립적으로 수행

### 3.7 설치·복구 로그 비교

- 사용자가 MSI, 설치 로그 및 복구 로그를 지정하여 비교
- MSI 패키지 해시 및 ProductCode 일관성 확인
- 설치 및 복구 로그의 관측 항목 비교
- 선택적으로 시간 범위를 지정한 Sysmon 프로세스 관측 수행
- Sysmon 조회를 선택하지 않으면 로그 비교만 수행

### 3.8 실험용 Canary 증거

- Canary 검증기는 과거 격리 실험에서 사용한 별도 검증 모듈
- 일반 MSI 분석 과정에서 Canary 파일이나 고정된 ProgramData 경로를 자동 조회하지 않음
- 과거 Canary 증거는 현재 실행 결과나 비인가 권한상승의 증거로 자동 간주하지 않음
- 향후 필요할 경우 별도의 증거 가져오기 기능으로 분리

### 3.9 보안 분석 보고서 출력

- HTML 형식의 보안 분석 보고서 생성
- TXT 형식의 상세 분석 보고서 생성
- 분석 일시 및 MSI 기본 정보 기록
- 위험 판정 및 판단 근거 기록
- ACL 및 실제 접근 검사 결과 포함
- 기본 분석에서 수집하지 않은 동적 증거는 미수집 상태로 표시
- 설치·복구 로그 비교 및 Sysmon 관측은 별도 보조 분석 보고서로 제공
- 분석 범위 및 한계 명시
- HTML 인코딩을 통한 분석 문자열의 안전한 출력

## 4. 시스템 아키텍처

```mermaid
flowchart TD
    A[MSI 파일 선택] --> B[MSI 정적 분석]
    B --> C[CustomAction 분석]
    C --> D[고권한 실행 후보 및 대상 경로 식별]

    D --> E[파일 및 디렉터리 ACL 분석]
    D --> F[현재 사용자 접근 권한 검사]

    E --> G[종합 보안 분석]
    F --> G

    G --> L[기본 분석 결과]

    P[선택적 MSI 로그 비교] --> Q[보조 증거 분석]
    R[선택적 Sysmon 조회] --> Q
    Q --> S[별도 비교 보고서]

    L --> M[Windows Forms GUI]
    L --> N[HTML 보고서]
    L --> O[TXT 보고서]
```

## 5. 위험 판정 및 검증 기준

### 5.1 위험 판정

| 상태 | 설명 |
|---|---|
| POTENTIAL | 고권한 실행 후보와 대상 파일의 수정 관련 ACL 권한이 식별된 상태 |
| REVIEW REQUIRED | 추가적인 권한 및 실행 경로 검토가 필요한 상태 |
| UNKNOWN | 분석에 필요한 정보가 부족하거나 명확한 판단이 어려운 상태 |

POTENTIAL은 잠재적인 보안 위험을 의미하며, 실제 권한상승 취약점이 확정되었다는 의미는 아니다.

### 5.2 ACL 분석 상태

| 상태 | 설명 |
|---|---|
| DETECTED | 대상 파일에서 일반 사용자 관련 수정 권한 지표가 탐지된 상태 |
| NOT CONFIRMED | 분석 범위 내에서 해당 권한이 확인되지 않은 상태 |
| UNKNOWN | 권한 관계가 불명확하거나 추가 검토가 필요한 상태 |

### 5.3 실제 파일 접근 검사 상태

| 상태 | 설명 |
|---|---|
| ALLOWED | 현재 사용자 기준 해당 파일 접근 요청 허용 |
| DENIED | 현재 사용자 기준 해당 파일 접근 요청 거부 |
| NOT TESTED | 해당 접근 검사를 수행하지 않은 상태 |
| UNKNOWN | 접근 요청 결과를 명확하게 판단할 수 없는 상태 |

### 5.4 실행 증거 검증 상태

| 상태 | 설명 |
|---|---|
| HISTORICAL EXECUTION VERIFIED | 과거 고권한 실행 증거 확인 |
| PROCESS CHAIN VERIFIED | 프로세스 GUID 기반 실행 관계 확인 |
| TEMPORAL CORRELATION | 시간 및 관련 실행 정보의 연관성 확인 |
| PARTIALLY CORRELATED | 일부 실행 증거만 연계된 상태 |
| NOT VERIFIED | 실행 증거가 충분히 확인되지 않은 상태 |
| BLOCKED | 관련 MSI 로그에서 권한 요구 등으로 작업이 차단된 상태 |

위 상태들은 서로 다른 분석 단계의 결과이며, 하나의 위험 등급으로 통합되는 것은 아니다.

과거 관리자 승인 설치에서의 SYSTEM 실행 확인은 비인가 권한상승 성공을 의미하지 않는다.

## 6. 기술 스택

| 구분 | 기술 |
|---|---|
| Programming Language | C# |
| Framework | .NET 10 |
| User Interface | Windows Forms |
| Operating System | Windows 10/11 (지원 버전 검증 필요) |
| MSI Package Creation | WiX Toolset |
| Process Monitoring | Microsoft Sysmon |
| Permission Analysis | Windows ACL, SID |
| Development Environment | Visual Studio Code |
| Optional Lab | Oracle VirtualBox (개발·회귀 실험 전용) |
| Version Control | Git, GitHub |
| Report Format | HTML, TXT |

## 7. 개발 및 실행 환경

### 기본 실행 환경

- Windows 10/11의 지원 버전 (실제 지원 범위는 배포 테스트로 확정)
- .NET 10 Windows Desktop Runtime 또는 자체 포함 배포본
- Windows Installer 서비스 및 `msi.dll`
- MSI 파일과 분석 대상 경로에 대한 읽기 권한

### 선택 기능 환경

- Microsoft Sysmon: 이벤트 수집 및 프로세스 관측 기능 사용 시에만 필요
- Ollama와 현재 지원 모델 `qwen3:4b`: 로컬 AI 보고서 생성 기능 사용 시 필요
- Ollama API 주소 변경 시 `MSI_ANALYZER_OLLAMA_URL` 환경 변수 사용. HTTP 루프백 주소의 `/api/chat` 경로만 허용
- 관리자 권한: 일부 보호된 파일·디렉터리의 ACL 또는 토큰 정보 조회 시 필요할 수 있음

### 개발·실험 전용 환경

- Oracle VirtualBox와 테스트용 Windows 가상 머신
- WiX Toolset 및 실험용 MSI 제작 환경
- 표준 사용자·관리자 계정과 Canary 실험 자료

VirtualBox와 Canary 실험 자료는 개발·회귀 검증용이며 일반 제품 실행의 필수 구성 요소가 아니다.

## 8. 프로젝트 활용 범위

본 프로젝트는 MSI 패키지의 설치·복구 관련 잠재적 보안 위험을 사전에 검토하기 위한 Windows 기반 분석 도구로 개발 중이다.

일반 분석은 사용자 PC에서 수행하며, 실행 증거 수집은 별도의 선택 기능으로 취급한다. 실제 상용 배포 전에는 지원 Windows 버전, 권한 요구사항, 설치·업데이트 절차, 코드 서명, 개인정보 처리 및 오탐·미탐 평가를 추가로 검증해야 한다.

---

**MSI Security Analyzer**

Windows MSI Installation and Repair Privilege Escalation Risk Analyzer

Capstone Design Project