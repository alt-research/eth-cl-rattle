// A long list in pages that its copies share. A copy costs nothing but a count, and a
// change to one of them copies only the page that it is on.

use std::sync::Arc;

/// All pages but the last one are full, with two to the power of `shift` items.
pub struct Pages<T> {
    pages: Arc<Vec<Arc<Vec<T>>>>,
    length: usize,
    shift: u32,
}

/// Which page a place is on.
fn page_of(place: usize, shift: u32) -> usize {
    place.wrapping_shr(shift)
}

/// How many items a full page has.
fn page_size(shift: u32) -> usize {
    1usize.wrapping_shl(shift)
}

/// The place on its page.
fn rest_of(place: usize, shift: u32) -> usize {
    place & page_size(shift).wrapping_sub(1)
}

impl<T> Pages<T> {
    pub fn new(items: Vec<T>, shift: u32) -> Pages<T> {
        let length = items.len();
        let size = page_size(shift);
        let mut pages = Vec::with_capacity(page_of(length, shift).saturating_add(1));
        let mut page = Vec::with_capacity(size.min(length));
        for item in items {
            page.push(item);
            if page.len() >= size {
                pages.push(Arc::new(page));
                page = Vec::with_capacity(size);
            }
        }
        if !page.is_empty() {
            page.shrink_to_fit();
            pages.push(Arc::new(page));
        }
        Pages {
            pages: Arc::new(pages),
            length,
            shift,
        }
    }

    pub fn len(&self) -> usize {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    pub fn get(&self, place: usize) -> Option<&T> {
        self.pages
            .get(page_of(place, self.shift))?
            .get(rest_of(place, self.shift))
    }

    /// The pages, whose items follow each other.
    pub fn pages(&self) -> &[Arc<Vec<T>>] {
        &self.pages
    }

    /// At most `count` items from a place on, as far as they are on one page.
    pub fn run(&self, place: usize, count: usize) -> &[T] {
        let Some(page) = self.pages.get(page_of(place, self.shift)) else {
            return &[];
        };
        let Some(rest) = page.get(rest_of(place, self.shift)..) else {
            return &[];
        };
        match rest.get(..count) {
            Some(run) => run,
            None => rest,
        }
    }
}

impl<T: Clone> Pages<T> {
    /// The same item again and again, for which one page is enough.
    pub fn repeat(item: T, count: usize, shift: u32) -> Pages<T> {
        let full = page_of(count, shift);
        let rest = rest_of(count, shift);
        let mut pages = Vec::with_capacity(full.saturating_add(1));
        if full > 0 {
            pages.resize(full, Arc::new(vec![item.clone(); page_size(shift)]));
        }
        if rest > 0 {
            pages.push(Arc::new(vec![item; rest]));
        }
        Pages {
            pages: Arc::new(pages),
            length: count,
            shift,
        }
    }

    /// The items of some lists, one list after the other, on pages of two to the power of
    /// `shift`. If all lists have pages of that size, and all but the last fill theirs,
    /// the pages are taken over as they are.
    pub fn joined(lists: Vec<Pages<T>>, shift: u32) -> Pages<T> {
        let mut is_whole = true;
        let mut length = 0usize;
        let mut count = 0usize;
        for list in &lists {
            is_whole = is_whole && list.shift == shift && rest_of(length, shift) == 0;
            length = length.saturating_add(list.length);
            count = count.saturating_add(list.pages.len());
        }
        if !is_whole {
            let mut items = Vec::with_capacity(length);
            for list in &lists {
                for page in list.pages() {
                    items.extend_from_slice(page);
                }
            }
            return Pages::new(items, shift);
        }
        let mut pages = Vec::with_capacity(count);
        for list in lists {
            // Nobody else has pages that were just made. Then this leaves them alone, which
            // matters if another thread made them: they are still in its core's cache.
            match Arc::try_unwrap(list.pages) {
                Ok(mut own) => pages.append(&mut own),
                Err(shared) => pages.extend_from_slice(&shared),
            }
        }
        Pages {
            pages: Arc::new(pages),
            length,
            shift,
        }
    }

    pub fn to_vec(&self) -> Vec<T> {
        let mut items = Vec::with_capacity(self.length);
        for page in self.pages() {
            items.extend_from_slice(page);
        }
        items
    }

    /// An item for changes.
    pub fn get_mut(&mut self, place: usize) -> Option<&mut T> {
        let page = Arc::make_mut(&mut self.pages).get_mut(page_of(place, self.shift))?;
        Arc::make_mut(page).get_mut(rest_of(place, self.shift))
    }

    /// Replaces the items at some places, which are quickest in order.
    pub fn put(&mut self, places: &[usize], items: &[T]) {
        let shift = self.shift;
        let pages = Arc::make_mut(&mut self.pages);
        let mut number = usize::MAX;
        let mut page: Option<&mut Vec<T>> = None;
        let mut rest = items;
        for place in places {
            let Some((item, after)) = rest.split_first() else {
                return;
            };
            rest = after;
            if page_of(*place, shift) != number {
                number = page_of(*place, shift);
                page = match pages.get_mut(number) {
                    Some(page) => Some(Arc::make_mut(page)),
                    None => None,
                };
            }
            if let Some(page) = &mut page
                && let Some(old) = page.get_mut(rest_of(*place, shift))
            {
                *old = item.clone();
            }
        }
    }

    /// Adds a page of items, which is quick if all pages before it are full.
    pub fn add_page(&mut self, items: Vec<T>) {
        let size = page_size(self.shift);
        if rest_of(self.length, self.shift) != 0 || items.is_empty() || items.len() > size {
            for item in items {
                self.push(item);
            }
            return;
        }
        self.length = self.length.saturating_add(items.len());
        Arc::make_mut(&mut self.pages).push(Arc::new(items));
    }

    pub fn push(&mut self, item: T) {
        let size = page_size(self.shift);
        let pages = Arc::make_mut(&mut self.pages);
        self.length = self.length.saturating_add(1);
        if let Some(page) = pages.last_mut()
            && page.len() < size
        {
            Arc::make_mut(page).push(item);
            return;
        }
        pages.push(Arc::new(vec![item]));
    }

    /// Takes out the last item.
    pub fn pop(&mut self) -> Option<T> {
        let pages = Arc::make_mut(&mut self.pages);
        let page = pages.last_mut()?;
        let is_last = page.len() <= 1;
        let item = Arc::make_mut(page).pop()?;
        if is_last {
            pages.pop();
        }
        self.length = self.length.saturating_sub(1);
        Some(item)
    }

    /// Cuts the list, or adds copies of an item.
    pub fn resize(&mut self, count: usize, item: T) {
        if count == self.length {
            return;
        }
        let shift = self.shift;
        let size = page_size(shift);
        let pages = Arc::make_mut(&mut self.pages);
        // Only full pages stay as they are.
        let full = page_of(count, shift);
        let kept = page_of(self.length.min(count), shift);
        let mut last = Vec::new();
        if let Some(page) = pages.get(kept) {
            last = page.to_vec();
        }
        pages.truncate(kept);
        if kept < full {
            last.resize(size, item.clone());
            pages.push(Arc::new(last));
            last = Vec::new();
            if pages.len() < full {
                pages.resize(full, Arc::new(vec![item.clone(); size]));
            }
        }
        let rest = rest_of(count, shift);
        if rest > 0 {
            last.resize(rest, item);
            pages.push(Arc::new(last));
        }
        self.length = count;
    }

    /// Takes over the pages of another list wherever they are equal, so that both share
    /// them. Says for each page whether it was.
    pub fn share(&mut self, other: &Pages<T>) -> Vec<bool>
    where
        T: PartialEq,
    {
        let mut same = Vec::with_capacity(self.pages.len());
        let is_alike = self.shift == other.shift;
        let mut others = other.pages();
        for page in Arc::make_mut(&mut self.pages).iter_mut() {
            let mut is_same = false;
            if let Some((old, after)) = others.split_first() {
                others = after;
                is_same = is_alike && **old == **page;
                if is_same {
                    *page = old.clone();
                }
            }
            same.push(is_same);
        }
        same
    }
}

impl<T> Clone for Pages<T> {
    fn clone(&self) -> Pages<T> {
        Pages {
            pages: self.pages.clone(),
            length: self.length,
            shift: self.shift,
        }
    }
}

impl<T: PartialEq> PartialEq for Pages<T> {
    fn eq(&self, other: &Pages<T>) -> bool {
        self.length == other.length && self.shift == other.shift && self.pages == other.pages
    }
}
