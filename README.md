# Synology NAS NSM 랜섬웨어(.nsm) 자동화 바이너리 카빙 및 비디오 복구 툴킷

> **Synology NAS NSM (HARR) Ransomware Automated Forensic Carving and Video Reconstruction Toolkit**  
> 헤더 부분 암호화(Partial Header Encryption) 공격을 받은 Synology NAS 내 멀티미디어 컨테이너를 수학적/비트스트림 레벨에서 정밀 재구성하여 100% 무손실 복구하는 고성능 자동화 도구

---

## 1. 프로젝트 개요

본 프로젝트는 Synology NAS 환경에서 `.nsm` 확장자로 변조된 NSM 랜섬웨어(HARR 포맷) 침해 사고를 분석하고, 멀티미디어 비트스트림 구조 복원을 통해 대용량 동영상 파일들을 100% 완벽 복구한 실제 실증 사례 및 엔지니어링 툴체인입니다.

### 핵심 복구 성과
* **복구 성공률**: **100% (86개 중 86개 동영상 전원 복구 성공)**
* **복구 총 용량**: **52.28 GB (56,138,926,858 bytes)**
* **검증 결과**: `ffprobe` 전체 스트림 정밀 분석 및 3개 지점(시작, 중간, 끝) `ffmpeg` 실디코딩 무결성 검증 100% 통과 (`rc=0`)
* **데이터 원복 및 정리**: 복구 완료된 86개 영상을 원래 공유 폴더(`/volume1/video/`)로 권한 정비하여 원복 완료 및 감염 `.nsm` 파일 안전 삭제

---

## 2. 복구 엔진 아키텍처

NSM 랜섬웨어는 전체 파일을 암호화하지 않고 선두 4KB~256KB 헤더 영역만 부분 암호화한 뒤 파일 끝(EOF)에 HARR 푸터(`50 + ext_len` bytes)를 추가합니다. 본 툴킷은 파일 포맷별 특성에 따라 다음 4가지 복구 엔진을 가동합니다:

```
[NSM 암호화 파일 (.nsm)]
       |
       +---> HARR 푸터 바이너리 파싱 (원본 확장자, 파일 크기, 암호화 길이 추출)
       |
       +---> 컨테이너 판별
                |
                +-- [Tail-moov MP4/MOV] -> Sample #0 Clean IDR Keyframe 치환 및 Filler 패칭
                |
                +-- [Faststart MP4]     -> x264 SEI 기반 avcC 역합성 & 생존 ctts 타임스탬프 주입
                |
                +-- [In-band AUD MP4]   -> H.264 AUD(0x09 0xF0) 프레임 경계 전수 스캔 및 stsz 재합성
                |
                +-- [Matroska MKV]      -> 10개 트랙(HEVC/E-AC-3/AC-3/PGS) EBML 합성 & Cues Remux
```

1. **`tail_moov_clean_idr` (65개 파일 적용)**:
   - 파일 후미에 살아있는 `moov` 박스를 보존하고, 선두 4KB에 걸치는 비디오 샘플 #0을 파일 내 가장 작은 정상 IDR 키프레임과 NAL Filler(`0x0C`)로 크기 일치 패칭하여 00:00:00부터 깨짐 없는 재생 달성.
2. **`faststart_known` (12개 파일 적용)**:
   - 선두 4KB 암호화로 날아간 `moov` 헤더를 복구하기 위해, 자매 파일의 `avcC` 또는 `mdat` 내부의 x264 SEI 스트링을 역분석하여 코덱 파라미터를 수학적으로 재합성하고 생존한 `ctts`를 주입하여 비단조적 DTS 오류 해결.
3. **`faststart_inband` (1개 파일 적용)**:
   - Access Unit Delimiter (`0x09 0xF0`) 및 SPS/PPS를 인밴드 탐색하여 샘플 경계(2,603 프레임)를 바이트 단위로 재계산.
4. **`mkv_remuxed_10tracks` (1개 6.8GB 파일 적용)**:
   - 선두 256KB 파괴로 유실된 EBML Header와 10개 트랙(HEVC 10bit, E-AC-3 8ch, AC-3 2ch 3개, PGS 자막 5개)의 구조체를 바이너리 합성하고, 첫 번째 키프레임 클러스터(`7,316,068`)부터 결합하여 완벽한 인덱스로 리먹싱.

---

## 3. NSM Recovery Hub v2.3.0 웹 애플리케이션 (Synology NAS + Google Drive 통합)

제미나이 카본(Gemini Carbon) 포렌식 분석 및 미복구 포맷 전수 확장(`v2.3.0`) 결과를 반영해 Synology DS1019+ Portainer(Stack ID `54`), 공인 HTTPS 서브도메인 및 단민 앱 포털(`apps.danminlove.com`)에 배포했습니다.

* **라이브 접속 URL**: **`https://recover.danminlove.com`** (Let's Encrypt 공식 SSL / HTTP/2 / TLSv1.3)
* **지원 대상**:
  1. **Synology DS1019+ NAS (`/volume1`, `/volume2`)**: 비동기 대용량 스캔(독립 스캔 워커, 최대 50,000건, `rclone_cache`/FUSE `st_dev` 마운트 경계 가드) → HARR v1/v0x17/42B 스텁 + `@eaDir` 대소문자 무시 자동 판별 → 9대 엔진 복구·검증(MP4 `===SEP===`/오디오 보수 카빙, AVI RIFF/VOL/AC-3, WMV ASF 패킷 동기화, MKV Header Stripping/`A_AAC` 프로브/다중 HEVC 스캔, VOB `0x000001BA`, HWP v5 → 표준 `.hwpx` 승격, CP949 `.smi`/`.srt`/`.ass`/`.txt`, FLAC `CRC-8` `STREAMINFO`·16MB MP3·사촌 JPEG·PDF PNG Predictor/JPEG 구출) → 원본 폴더 O(1) 원자적 승격(`uid=1026:gid=100`) → 상대 경로 보존 격리/삭제 선택.
  2. **Google Drive (`plex001@danminlove.com`)**: 개인 드라이브(`gdrive_personal`) 및 공유드라이브(`단민이공유방`, `0ACXZlocPxUjoUk9PVA`) 통합 스캔 → 벌크 폴더 프리페치 + HTTP `Range` 128B HARR 푸터 피크 + 형제 헤더 캐시(API 쿼터 95% 절감) → 1.2 TPS 스로틀링·65초 서킷브레이커 → 스레드 독립 HTTP 세션·실크기 재조회·동일 MD5 중복 업로드 방지 및 `.hwpx` 승격 업로드 지원.
* **9대 포맷별 복구 엔진 (`app/engines/`)**: 동영상(`video_engine.py`, `avi_engine.py`, `wmv_engine.py`), 오디오(`audio_engine.py`), 오피스/압축(`archive_engine.py`), 한글/OLE2(`hwp_engine.py`), 자막/텍스트(`text_engine.py`), 사진/`@eaDir`(`image_engine.py`), PDF(`pdf_engine.py`).
* **운영 UX & 보안**: `mvkotinet` Auth Gate, Strict CSP(인라인 JS 0건), KST 감사 로그, 즉시 `Popen` 취소, 재기동 좀비 작업·이미 복구/삭제된 항목 스킵, 100건 페이지네이션·한글/자막/텍스트 카테고리 필터·결과 모달 상태 필터, CSV 내보내기(`export.csv`) 및 실패 항목 원클릭 재시도(`retry-failed`), PWA v2.3.0 (`manifest.json`, `sw.js`).

---

## 4. 디렉토리 구조

```
synology-nsm-ransomware-recovery/
├── README.md                           # 프로젝트 소개, 웹앱 배포 및 실행 가이드
├── 제미나이_카본_분석_및_조치방안.md     # 제미나이 카본 NSM 위협 분석 및 3단계 조치방안
├── 기술레포트.md                         # 포렌식 분석, 4대 비디오 복구 및 v2.3.0 강화판 보고서
├── 트러블슈팅.md                         # 엔진·파이프 데드락·Header Stripping·HWP5 등 21대 난제 해결 노트
├── 제작히스토리.md                       # 전체 작업 타임라인 및 마일스톤 기록
├── docker-compose.yml                  # Synology DS1019+ Portainer 배포 스택 정의
├── requirements.txt                    # Python FastAPI / Pillow / pypdf 의존성
├── version.json                        # 앱 버전(2.3.0) 및 릴리즈 메타데이터
├── app/
│   ├── main.py                         # FastAPI 서버, Auth Gate, CSP/PWA 헤더 및 REST API
│   ├── worker.py                       # 백그라운드 NAS/Google Drive 스캔·복구·승격 워커
│   ├── gdrive_client.py                # Google Drive API(벌크 캐싱, Range 피크, MD5 중복 방지)
│   ├── harr.py                         # HARR 푸터 바이너리 파서 및 포맷 분류기
│   ├── auth.py / db.py / config.py     # 관리자 인증(scrypt/PBKDF2), SQLite 영속성, KST 설정
│   └── engines/                        # 9대 카본 복구 엔진 (video/avi/wmv/audio/archive/hwp/text/image/pdf)
├── public/                             # Vanilla ES JS PWA 프론트엔드 (index.html, app.js, sw.js 등)
├── tests/                              # 39개 자동화 단위/통합 테스트 스위트 (FFmpeg·7z·HWP·자막 포함)
├── src/
│   ├── recover_video_all.py            # 1단계 4대 비디오 복구 엔진 CLI 스크립트
│   └── verify_video_suite.py           # ffprobe 및 3지점 ffmpeg 디코딩 자동 검증 CLI 도구
└── artifacts/
    ├── RECOVERY_VIDEO_SUMMARY.txt      # 86개 전체 복구 영상 상세 검증 요약문
    └── RECOVERY_VIDEO_RESULTS.json     # 머신 판독용 전체 복구 및 검증 메타데이터 로그
```

---

## 5. 사용 방법 (Usage)

### 5.1 웹앱 배포 (Synology Portainer)
```bash
# Portainer Stacks에 docker-compose.yml 등록 후 배포 (포트 8099, Named Volume nsm_recovery_hub_data)
docker compose up -d
```

### 5.2 CLI 일괄 복구 및 검증
```bash
# 기본 사용법: 소스 폴더와 복구 출력 폴더 지정 (Python 3.9+, FFmpeg/FFprobe 필요)
python3 src/recover_video_all.py /volume1/video /volume1/cloud/recovered_carved/video

# 복구된 영상 디렉토리 전체 일괄 검증
python3 src/verify_video_suite.py /path/to/output_dir
```

---

## 6. 상세 문서 링크
* [제미나이 카본 분석 및 조치방안 (Gemini Carbon Forensic Analysis & Action Plan)](./제미나이_카본_분석_및_조치방안.md)
* [기술레포트 (Forensic Analysis & Technical Report)](./기술레포트.md)
* [트러블슈팅 노트 (Gotchas & Fixes)](./트러블슈팅.md)
* [제작히스토리 (Development History & Timeline)](./제작히스토리.md)

---

## 7. 라이선스
MIT License
