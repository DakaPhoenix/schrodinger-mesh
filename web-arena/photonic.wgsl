// WebGPU WGSL Compute Shader for Mach-Zehnder Interferometer (MZI) 16-Channel Phase-Mesh
// & Schrodinger Observer-Collapse Wavefront Visualization (mdm.dakaphx.cloud/arena/).

struct Params {
    time: f32,
    coherence: f32,
    attack_phase: f32,
    paused: f32,
};

@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read_write> channels: array<vec4<f32>, 16>;

@compute @workgroup_size(16)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let idx = gid.x;
    if (idx >= 16u) {
        return;
    }
    let fidx = f32(idx);
    let t = params.time * (1.0 - params.paused);
    let theta = 0.35 + fidx * 0.11 + t * 0.6;
    let nominal_amp = 0.25 * cos(theta);
    let attack_amp = (1.0 - params.coherence) * sin(theta * 3.0 + params.attack_phase + fidx * 0.8);
    let interference = nominal_amp - attack_amp;
    let energy = clamp(abs(interference) * 2.4, 0.05, 1.0);
    // xy = complex wave amplitude, z = coherence energy, w = Kleene state (+1, 0, -1)
    let kleene = select(select(1.0, 0.0, params.coherence < 0.85), -1.0, params.coherence < 0.40);
    channels[idx] = vec4<f32>(nominal_amp, interference, energy, kleene);
}
