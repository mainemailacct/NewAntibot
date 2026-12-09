package challenge

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math/rand/v2"
)

// Puzzle geometry (pixels).
const (
	PuzzleW   = 320
	PuzzleH   = 160
	PieceSize = 48
	// PuzzleMaxX is the largest valid gap x offset.
	PuzzleMaxX = PuzzleW - PieceSize
	// Tolerance is the accepted |x - offset| in pixels.
	Tolerance = 4
)

// Geometry derives the gap position from the ticket seed: x in [PieceSize, PuzzleMaxX]
// (never at the start position 0) and y so that the piece stays inside the image.
func Geometry(seed []byte) (x, y int) {
	r := rng(seed, "geo")
	x = PieceSize + r.IntN(PuzzleMaxX-PieceSize+1)
	y = r.IntN(PuzzleH - PieceSize + 1)
	return x, y
}

func rng(seed []byte, label string) *rand.Rand {
	h := sha256.Sum256(append(append([]byte("ab-puzzle-1|"), seed...), label...))
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:16])))
}

func background(seed []byte) *image.NRGBA {
	r := rng(seed, "bg")
	img := image.NewNRGBA(image.Rect(0, 0, PuzzleW, PuzzleH))
	// Smooth-ish noise: random blocks plus per-pixel jitter so the piece content is not uniform.
	var base [PuzzleW/8 + 1][PuzzleH/8 + 1][3]uint8
	for i := range base {
		for j := range base[i] {
			base[i][j] = [3]uint8{uint8(60 + r.IntN(140)), uint8(60 + r.IntN(140)), uint8(60 + r.IntN(140))}
		}
	}
	for y := 0; y < PuzzleH; y++ {
		for x := 0; x < PuzzleW; x++ {
			b := base[x/8][y/8]
			j := r.IntN(41) - 20
			img.SetNRGBA(x, y, color.NRGBA{clamp8(int(b[0]) + j), clamp8(int(b[1]) + j), clamp8(int(b[2]) + j), 255})
		}
	}
	return img
}

func clamp8(v int) uint8 { return uint8(max(0, min(255, v))) }

func encode(img image.Image) []byte {
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	_ = enc.Encode(&buf, img)
	return buf.Bytes()
}

// BackgroundPNG renders the puzzle background with the gap at the seed's position.
func BackgroundPNG(seed []byte) []byte {
	gx, gy := Geometry(seed)
	img := background(seed)
	for y := 0; y < PieceSize; y++ {
		for x := 0; x < PieceSize; x++ {
			edge := x == 0 || y == 0 || x == PieceSize-1 || y == PieceSize-1
			c := color.NRGBA{30, 30, 30, 255}
			if edge {
				c = color.NRGBA{255, 255, 255, 255}
			}
			img.SetNRGBA(gx+x, gy+y, c)
		}
	}
	return encode(img)
}

// PiecePNG renders the piece: the background patch under the gap with a light outline.
func PiecePNG(seed []byte) []byte {
	gx, gy := Geometry(seed)
	bg := background(seed)
	img := image.NewNRGBA(image.Rect(0, 0, PieceSize, PieceSize))
	for y := 0; y < PieceSize; y++ {
		for x := 0; x < PieceSize; x++ {
			c := bg.NRGBAAt(gx+x, gy+y)
			if x == 0 || y == 0 || x == PieceSize-1 || y == PieceSize-1 {
				c = color.NRGBA{255, 255, 0, 255}
			}
			img.SetNRGBA(x, y, c)
		}
	}
	return encode(img)
}
