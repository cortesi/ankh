//! The screenshot part: the captured image, its crop, and its blurs. The
//! module is pure: it holds no egui state and does no I/O.
//!
//! A blur replaces each block of a region with the mean color of the block,
//! so no text in the region stays readable. The part holds the PNG of the crop
//! of the blurred image.

use std::{fmt, io::Cursor, sync::Arc};

use crate::error::Error;

/// The media type of the screenshot part.
pub const PNG_TYPE: &str = "image/png";

/// The side of a block of a blur, in pixels. A larger block hides more.
const BLUR_BLOCK: u32 = 12;

/// An image in 8-bit RGBA, row by row from the top.
#[derive(Clone, PartialEq, Eq)]
pub struct Image {
    /// The width in pixels.
    width: u32,
    /// The height in pixels.
    height: u32,
    /// The RGBA bytes, four for each pixel.
    rgba: Arc<[u8]>,
}

impl fmt::Debug for Image {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Image")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

impl Image {
    /// Makes an image from RGBA bytes. Refuses bytes that do not hold four
    /// bytes for each pixel, and an empty image.
    pub fn from_rgba(width: u32, height: u32, rgba: Vec<u8>) -> Result<Self, Error> {
        let expected = (width as usize) * (height as usize) * 4;
        if width == 0 || height == 0 || rgba.len() != expected {
            return Err(Error::BadImage);
        }
        Ok(Self {
            width,
            height,
            rgba: rgba.into(),
        })
    }

    /// Makes an image from an `egui` image, such as a screenshot.
    pub fn from_color_image(image: &egui::ColorImage) -> Result<Self, Error> {
        let [width, height] = image.size;
        let rgba = image
            .pixels
            .iter()
            .flat_map(|pixel| pixel.to_srgba_unmultiplied())
            .collect();
        Self::from_rgba(
            u32::try_from(width).map_err(|_| Error::BadImage)?,
            u32::try_from(height).map_err(|_| Error::BadImage)?,
            rgba,
        )
    }

    /// Returns the width in pixels.
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Returns the height in pixels.
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Returns the RGBA bytes.
    pub fn rgba(&self) -> &[u8] {
        &self.rgba
    }

    /// Returns the rectangle of the whole image.
    pub const fn bounds(&self) -> PixelRect {
        PixelRect::new(0, 0, self.width, self.height)
    }

    /// Returns the image as an `egui` image, for a texture.
    pub fn to_color_image(&self) -> egui::ColorImage {
        egui::ColorImage::from_rgba_unmultiplied(
            [self.width as usize, self.height as usize],
            &self.rgba,
        )
    }

    /// Returns a copy of the image with each region blurred.
    pub(crate) fn blurred(&self, regions: &[PixelRect]) -> Self {
        if regions.is_empty() {
            return self.clone();
        }
        let mut rgba = self.rgba.to_vec();
        for region in regions {
            if let Some(region) = region.intersect(self.bounds()) {
                self.blur_into(&mut rgba, region);
            }
        }
        Self {
            rgba: rgba.into(),
            ..*self
        }
    }

    /// Replaces each block of `region` in `rgba` with the mean color of the
    /// block.
    fn blur_into(&self, rgba: &mut [u8], region: PixelRect) {
        let stride = self.width as usize * 4;
        for block_y in (region.y..region.bottom()).step_by(BLUR_BLOCK as usize) {
            for block_x in (region.x..region.right()).step_by(BLUR_BLOCK as usize) {
                let block = PixelRect::new(
                    block_x,
                    block_y,
                    BLUR_BLOCK.min(region.right() - block_x),
                    BLUR_BLOCK.min(region.bottom() - block_y),
                );
                let mut sum = [0u64; 4];
                for (x, y) in block.pixels() {
                    let at = y as usize * stride + x as usize * 4;
                    for (total, value) in sum.iter_mut().zip(&rgba[at..at + 4]) {
                        *total += u64::from(*value);
                    }
                }
                let count = u64::from(block.width) * u64::from(block.height);
                let mean = sum.map(|total| u8::try_from(total / count).unwrap_or(u8::MAX));
                for (x, y) in block.pixels() {
                    let at = y as usize * stride + x as usize * 4;
                    rgba[at..at + 4].copy_from_slice(&mean);
                }
            }
        }
    }

    /// Returns the part of the image inside `region`, which lies inside the
    /// image.
    pub(crate) fn cropped(&self, region: PixelRect) -> Self {
        if region == self.bounds() {
            return self.clone();
        }
        let stride = self.width as usize * 4;
        let mut rgba = Vec::with_capacity(region.width as usize * region.height as usize * 4);
        for y in region.y..region.bottom() {
            let start = y as usize * stride + region.x as usize * 4;
            rgba.extend_from_slice(&self.rgba[start..start + region.width as usize * 4]);
        }
        Self {
            width: region.width,
            height: region.height,
            rgba: rgba.into(),
        }
    }

    /// Encodes the image as a PNG file.
    pub(crate) fn encode_png(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut encoder = png::Encoder::new(&mut bytes, self.width, self.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .expect("a PNG header of a non-empty image writes to memory");
        writer
            .write_image_data(&self.rgba)
            .expect("the image holds four bytes for each pixel");
        writer.finish().expect("a PNG file finishes in memory");
        bytes
    }

    /// Decodes an 8-bit RGBA PNG file, such as the screenshot part of a
    /// bundle.
    pub fn decode_png(bytes: &[u8]) -> Result<Self, Error> {
        let decoder = png::Decoder::new(Cursor::new(bytes));
        let mut reader = decoder.read_info().map_err(|_| Error::BadImage)?;
        let size = reader.output_buffer_size().ok_or(Error::BadImage)?;
        let mut rgba = vec![0; size];
        let info = reader.next_frame(&mut rgba).map_err(|_| Error::BadImage)?;
        if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
            return Err(Error::BadImage);
        }
        rgba.truncate(info.buffer_size());
        Self::from_rgba(info.width, info.height, rgba)
    }
}

/// A rectangle of pixels of an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PixelRect {
    /// The left edge.
    pub x: u32,
    /// The top edge.
    pub y: u32,
    /// The width.
    pub width: u32,
    /// The height.
    pub height: u32,
}

impl PixelRect {
    /// Makes a rectangle.
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Returns the rectangle of pixels that covers the `egui` rectangle `rect`
    /// in points, at `pixels_per_point`, inside `bounds`. Returns `None` for a
    /// rectangle without pixels inside `bounds`.
    pub fn from_points(rect: egui::Rect, pixels_per_point: f32, bounds: Self) -> Option<Self> {
        let edge = |value: f32| (value * pixels_per_point).max(0.0) as u32;
        let left = edge(rect.min.x);
        let top = edge(rect.min.y);
        let right = edge(rect.max.x.ceil().max(rect.max.x));
        let bottom = edge(rect.max.y.ceil().max(rect.max.y));
        Self::new(
            left,
            top,
            right.saturating_sub(left),
            bottom.saturating_sub(top),
        )
        .intersect(bounds)
    }

    /// Returns the right edge, which the rectangle does not hold.
    pub const fn right(self) -> u32 {
        self.x + self.width
    }

    /// Returns the bottom edge, which the rectangle does not hold.
    pub const fn bottom(self) -> u32 {
        self.y + self.height
    }

    /// Returns whether the rectangle holds no pixel.
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Returns the pixels that both rectangles hold, or `None` when they hold
    /// none.
    pub fn intersect(self, other: Self) -> Option<Self> {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());
        let rect = Self::new(x, y, right.saturating_sub(x), bottom.saturating_sub(y));
        (!rect.is_empty()).then_some(rect)
    }

    /// Returns whether `self` holds each pixel of `other`.
    pub const fn contains(self, other: Self) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.right() <= self.right()
            && other.bottom() <= self.bottom()
    }

    /// Returns the coordinates of each pixel, row by row.
    fn pixels(self) -> impl Iterator<Item = (u32, u32)> {
        (self.y..self.bottom()).flat_map(move |y| (self.x..self.right()).map(move |x| (x, y)))
    }
}

/// A screenshot that the product captured, for the screenshot part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screenshot {
    /// The captured image.
    pub image: Image,
    /// The crop that the part starts with, such as the active pane or a
    /// region that the person selected. `None` holds the whole image.
    pub crop: Option<PixelRect>,
    /// The regions of the image that can show data of the person, each with
    /// its notice. The sheet shows the notice while the crop holds a pixel of
    /// the region.
    pub warnings: Vec<ImageWarning>,
}

/// A region of a screenshot that can show data of the person, such as a
/// sidebar that lists other audits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageWarning {
    /// The region.
    pub rect: PixelRect,
    /// The notice, such as "The crop holds the job sidebar".
    pub text: String,
}

/// The edits of the person to a screenshot: the crop and the blurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageEdits {
    /// The crop, inside the image.
    pub crop: PixelRect,
    /// The blurred regions, inside the image, in the order of the person.
    pub blurs: Vec<PixelRect>,
}

impl ImageEdits {
    /// Returns the edits that a screenshot starts with: its crop, inside the
    /// image, and no blur.
    pub(crate) fn initial(screenshot: &Screenshot) -> Self {
        let bounds = screenshot.image.bounds();
        Self {
            crop: screenshot
                .crop
                .and_then(|crop| crop.intersect(bounds))
                .unwrap_or(bounds),
            blurs: Vec::new(),
        }
    }
}

/// The result of the edits to a screenshot: the blurred image and the PNG of
/// its crop. A draft keeps it, so that an edit of another part encodes no PNG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The whole image, with each blur.
    pub blurred: Image,
    /// The crop of the edits.
    pub crop: PixelRect,
    /// The PNG of the crop of the blurred image: the bytes of the part.
    pub png: Vec<u8>,
}

impl Rendered {
    /// Applies `edits` to `screenshot`.
    pub(crate) fn new(screenshot: &Screenshot, edits: &ImageEdits) -> Self {
        let blurred = screenshot.image.blurred(&edits.blurs);
        let png = blurred.cropped(edits.crop).encode_png();
        Self {
            blurred,
            crop: edits.crop,
            png,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns an image whose pixel `(x, y)` has the red value `x` and the
    /// green value `y`.
    fn gradient(width: u32, height: u32) -> Image {
        let mut rgba = Vec::new();
        for y in 0..height {
            for x in 0..width {
                rgba.extend_from_slice(&[x as u8, y as u8, 0, 255]);
            }
        }
        Image::from_rgba(width, height, rgba).unwrap()
    }

    #[test]
    fn png_round_trip_keeps_each_pixel() {
        let image = gradient(30, 20);
        let decoded = Image::decode_png(&image.encode_png()).unwrap();
        assert_eq!(decoded, image);
        assert_eq!(Image::decode_png(b"not a png"), Err(Error::BadImage));
    }

    #[test]
    fn crop_holds_the_region() {
        let image = gradient(30, 20);
        let crop = image.cropped(PixelRect::new(5, 4, 3, 2));
        assert_eq!((crop.width(), crop.height()), (3, 2));
        assert_eq!(&crop.rgba()[..4], &[5, 4, 0, 255]);
        assert_eq!(&crop.rgba()[20..], &[7, 5, 0, 255]);
    }

    #[test]
    fn blur_replaces_each_block_with_its_mean() {
        let image = gradient(30, 20);
        let blurred = image.blurred(&[PixelRect::new(0, 0, 24, 12)]);
        let pixel = |image: &Image, x: usize, y: usize| {
            let at = (y * 30 + x) * 4;
            image.rgba()[at..at + 4].to_vec()
        };
        // The first block holds x and y from 0 to 11, so its mean is 5.
        assert_eq!(pixel(&blurred, 0, 0), [5, 5, 0, 255]);
        assert_eq!(pixel(&blurred, 11, 11), [5, 5, 0, 255]);
        assert_eq!(pixel(&blurred, 12, 0), [17, 5, 0, 255]);
        // A pixel outside the region keeps its color.
        assert_eq!(pixel(&blurred, 25, 13), pixel(&image, 25, 13));
        // A region outside the image changes nothing.
        assert_eq!(image.blurred(&[PixelRect::new(40, 40, 5, 5)]), image);
    }

    #[test]
    fn rect_from_points_scales_and_clamps() {
        let bounds = PixelRect::new(0, 0, 100, 50);
        let rect = egui::Rect::from_min_max(egui::pos2(10.0, 5.0), egui::pos2(30.5, 40.0));
        assert_eq!(
            PixelRect::from_points(rect, 2.0, bounds),
            Some(PixelRect::new(20, 10, 42, 40))
        );
        let outside = egui::Rect::from_min_max(egui::pos2(60.0, 0.0), egui::pos2(70.0, 10.0));
        assert_eq!(PixelRect::from_points(outside, 2.0, bounds), None);
        assert_eq!(
            PixelRect::new(0, 0, 10, 10).intersect(PixelRect::new(5, 5, 10, 10)),
            Some(PixelRect::new(5, 5, 5, 5))
        );
    }
}
