//! criterion 性能基准测试（100 / 1000 台合成企业网拓扑推导）

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use topoforge_core::{discover_default, generate_synthetic_campus};

fn bench_discover(c: &mut Criterion) {
    let snap_100 = generate_synthetic_campus(100, 42);
    let snap_1000 = generate_synthetic_campus(1000, 42);

    c.bench_function("discover_100_devices", |b| {
        b.iter(|| discover_default(black_box(&snap_100)))
    });
    c.bench_function("discover_1000_devices", |b| {
        b.iter(|| discover_default(black_box(&snap_1000)))
    });
}

criterion_group!(benches, bench_discover);
criterion_main!(benches);
