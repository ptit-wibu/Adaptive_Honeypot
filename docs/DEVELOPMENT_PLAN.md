# Kế hoạch phát triển

## Tuần 1 — Kiến trúc và Network

- đóng băng kiến trúc;
- tạo repository;
- tạo `NetworkEvent`;
- bắt đầu listener;
- viết test cơ bản.

## Tuần 2 — Listener và Deception tối thiểu

- xử lý connection/session;
- tạo `connection_id`;
- cơ chế response tối thiểu;
- giới hạn payload.

## Tuần 3 — Detection

- xây dựng detection rules;
- triển khai detector;
- unit test;
- kiểm tra `DetectionResult`.

## Tuần 4 — Attacker State

- triển khai `AttackerState`;
- triển khai `AttackerTracker`;
- hỗ trợ nhiều attacker;
- kiểm tra isolation.

## Tuần 5 — Attack Stage

- triển khai stage classifier;
- kiểm tra stage transition;
- viết stage tests.

## Tuần 6 — Adaptive Policy

- triển khai action;
- triển khai Rule-based Policy;
- kết nối Stage → Policy;
- kiểm tra action selection.

## Tuần 7 — Deception Engine

- triển khai Deception Engine;
- fake banners;
- fake service responses;
- honeytokens;
- test response end-to-end.

## Tuần 8 — Telemetry và Storage

- triển khai Telemetry Collector;
- triển khai SQLite;
- liên kết event;
- tích hợp pipeline.

## Tuần 9 — Đánh giá

- Static Baseline;
- Rule-based Adaptive;
- xây dựng metric;
- chạy demo scenario;
- debug và ổn định.

## Tuần 10 — Q-learning và hoàn thiện

Nếu MVP đã ổn định:

- triển khai Tabular Q-learning;
- tích hợp reward;
- chạy thí nghiệm;
- hoàn thiện document;
- chuẩn bị báo cáo và slide.

## Thứ tự ưu tiên

```text
MVP Core
   >
Telemetry / Evaluation
   >
Q-learning
```

Nếu Q-learning ảnh hưởng đến sự ổn định của pipeline chính, ưu tiên hoàn thành và tài liệu hóa MVP trước.
