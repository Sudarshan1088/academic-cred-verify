"""
Exports trained PyTorch EfficientNet-B0 ELA weights to backend/models/ela_tamper.onnx.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import torch
from train_ela_cnn import build_model


def export_to_onnx(checkpoint: Path | None, output_onnx: Path) -> None:
    model = build_model(num_classes=2, pretrained=(checkpoint is None))
    if checkpoint is not None and checkpoint.exists():
        state = torch.load(checkpoint, map_location="cpu", weights_only=True)
        model.load_state_dict(state)
        print(f"Loaded weights from {checkpoint}")
    else:
        print("No checkpoint provided; exporting architecture with baseline initialization")

    model.eval()
    dummy_input = torch.randn(1, 3, 256, 256, dtype=torch.float32)
    output_onnx.parent.mkdir(parents=True, exist_ok=True)

    torch.onnx.export(
        model,
        dummy_input,
        str(output_onnx),
        export_params=True,
        opset_version=17,
        do_constant_folding=True,
        input_names=["ela_residual"],
        output_names=["logits"],
        dynamic_axes={"ela_residual": {0: "batch_size"}, "logits": {0: "batch_size"}},
    )
    print(f"Exported ONNX model to {output_onnx}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Export ELA EfficientNet-B0 checkpoint to ONNX")
    parser.add_argument("--checkpoint", type=Path, default=None)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "backend" / "models" / "ela_tamper.onnx",
    )
    args = parser.parse_args()
    export_to_onnx(args.checkpoint, args.out)

