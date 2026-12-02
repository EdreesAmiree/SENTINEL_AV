#!/usr/bin/env python3
"""Generate SENTINEL's application icon (shield + check mark) as a multi-size .ico."""
from PIL import Image, ImageDraw

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# shield silhouette
def shield(w):
    m = w * 0.08
    left, right = m, w - m
    top, bottom = m * 0.9, w - m * 0.6
    shoulder = top + (bottom - top) * 0.52
    pts = [
        (left, top + (bottom - top) * 0.06),
        (w / 2, top),
        (right, top + (bottom - top) * 0.06),
        (right, shoulder),
        (w / 2, bottom),
        (left, shoulder),
    ]
    return pts

pts = shield(S)
d.polygon(pts, fill=(47, 129, 247, 255))

# subtle inner shadow band
d.polygon([(p[0], p[1]) for p in pts[:4]] + [(pts[4][0], pts[4][1] * 0.995)],
          fill=(31, 100, 205, 255))
d.polygon(pts, fill=(47, 129, 247, 255))

# white check mark
w = S
d.line([(w*0.33, w*0.50), (w*0.45, w*0.63), (w*0.69, w*0.36)],
       fill=(255, 255, 255, 255), width=int(w*0.085), joint="curve")
# round the check ends
for cx, cy in [(w*0.33, w*0.50), (w*0.45, w*0.63), (w*0.69, w*0.36)]:
    r = w*0.0425
    d.ellipse([cx-r, cy-r, cx+r, cy+r], fill=(255,255,255,255))

img.save("/home/user/SENTINEL/resources/sentinel.ico",
         sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
img.resize((256,256), Image.LANCZOS).save("/home/user/SENTINEL/resources/sentinel_256.png")
print("icon written")
