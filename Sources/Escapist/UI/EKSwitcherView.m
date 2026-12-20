#import "../Kernel/EKLog.h"
#import "EKNativeDeck.h"
#import "EKSwitcherView.h"

@implementation EKSwitcherItem
@end

static const CGFloat kCardScale = 0.64;      // the card against the app's full size
static const CGFloat kFirstStep = 0.62;      // the first step to the left, in card widths
static const CGFloat kStepShrink = 0.78;     // each further step, against the one before
static const CGFloat kHeaderHeight = 36;     // icon and name above the card

@interface EKSwitcherCard : UIView
@property (strong) EKSwitcherItem *item;
@property (strong) UIView *shadowView, *clip, *content, *dim;
@property (strong) UIView *header;
@end

@implementation EKSwitcherCard
@end

@interface EKSwitcherView () <UIScrollViewDelegate, UIGestureRecognizerDelegate>
@end

@implementation EKSwitcherView {
    CGSize _appSize;
    NSMutableArray<EKSwitcherCard *> *_cards;
    UIVisualEffectView *_backdrop;
    UIView *_backdropDim;
    UIScrollView *_scroll;
    CGFloat _cornerRadius;
    BOOL _leaving;
    EKNativeDeck *_deck;
}

- (instancetype)initWithFrame:(CGRect)frame appSize:(CGSize)appSize items:(NSArray<EKSwitcherItem *> *)items
{
    if (!(self = [super initWithFrame:frame])) return nil;
    _appSize = appSize.width > 0 ? appSize : frame.size;
    // the display's own corner radius, as iOS rounds the cards (scaled with the card)
    CGFloat display = 39;
    @try {
        id r = [UIScreen.mainScreen valueForKey:@"_displayCornerRadius"];
        if ([r respondsToSelector:@selector(doubleValue)] && [r doubleValue] > 0) display = [r doubleValue];
    } @catch (NSException *e) {}
    _cornerRadius = display * kCardScale;

    _backdrop = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemThinMaterialDark]];
    _backdrop.frame = self.bounds;
    _backdrop.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self addSubview:_backdrop];
    _backdropDim = [[UIView alloc] initWithFrame:self.bounds];
    _backdropDim.backgroundColor = [UIColor colorWithWhite:0 alpha:0.25];
    _backdropDim.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self addSubview:_backdropDim];

    _scroll = [[UIScrollView alloc] initWithFrame:self.bounds];
    _scroll.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _scroll.showsHorizontalScrollIndicator = NO;
    _scroll.showsVerticalScrollIndicator = NO;
    _scroll.alwaysBounceHorizontal = YES;
    _scroll.decelerationRate = UIScrollViewDecelerationRateFast;
    _scroll.delegate = self;
    [self addSubview:_scroll];
    UITapGestureRecognizer *tapOutside = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(tappedOutside:)];
    [_scroll addGestureRecognizer:tapOutside];

    _cards = [NSMutableArray array];
    for (EKSwitcherItem *item in items) [_cards addObject:[self makeCard:item]];
    // newer cards lie on older ones
    for (EKSwitcherCard *c in _cards.reverseObjectEnumerator) {
        [_scroll addSubview:c.header];
        [_scroll addSubview:c];
    }
    [self updateContentSizeKeepingFocus:0];
    [self requestGeometry];
    return self;
}

#pragma mark Cards

- (CGSize)cardSize { return CGSizeMake(_appSize.width * kCardScale, _appSize.height * kCardScale); }

- (EKSwitcherCard *)makeCard:(EKSwitcherItem *)item
{
    CGSize cs = self.cardSize;
    EKSwitcherCard *card = [[EKSwitcherCard alloc] initWithFrame:CGRectMake(0, 0, cs.width, cs.height)];
    card.item = item;
    card.layer.shadowColor = UIColor.blackColor.CGColor;
    card.layer.shadowOpacity = 0.35;
    card.layer.shadowRadius = 22;
    card.layer.shadowOffset = CGSizeMake(0, 8);
    card.layer.shadowPath = [UIBezierPath bezierPathWithRoundedRect:card.bounds cornerRadius:_cornerRadius].CGPath;

    card.clip = [[UIView alloc] initWithFrame:card.bounds];
    card.clip.layer.cornerRadius = _cornerRadius;
    card.clip.layer.cornerCurve = kCACornerCurveContinuous;
    card.clip.clipsToBounds = YES;
    card.clip.backgroundColor = UIColor.blackColor;
    [card addSubview:card.clip];

    // the app's screen at full size, scaled down into the card
    card.content = [[UIView alloc] initWithFrame:CGRectMake(0, 0, _appSize.width, _appSize.height)];
    card.content.userInteractionEnabled = NO;
    if (item.snapshot) {
        item.snapshot.frame = card.content.bounds;
        [card.content addSubview:item.snapshot];
    }
    card.content.transform = CGAffineTransformMakeScale(kCardScale, kCardScale);
    card.content.center = CGPointMake(cs.width / 2, cs.height / 2);
    [card.clip addSubview:card.content];

    // cards further back are a little darker, as in iOS's deck
    card.dim = [[UIView alloc] initWithFrame:card.bounds];
    card.dim.backgroundColor = UIColor.blackColor;
    card.dim.alpha = 0;
    card.dim.userInteractionEnabled = NO;
    [card.clip addSubview:card.dim];

    UIView *header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, cs.width, kHeaderHeight)];
    header.userInteractionEnabled = NO;
    UIImageView *icon = [[UIImageView alloc] initWithFrame:CGRectMake(0, 2, 28, 28)];
    icon.image = item.icon;
    icon.layer.cornerRadius = 28 * 0.225;
    icon.layer.cornerCurve = kCACornerCurveContinuous;
    icon.clipsToBounds = YES;
    [header addSubview:icon];
    UILabel *name = [[UILabel alloc] initWithFrame:CGRectMake(36, 2, cs.width - 36, 28)];
    name.text = item.title;
    name.textColor = UIColor.whiteColor;
    name.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    [header addSubview:name];
    card.header = header;

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(cardTapped:)];
    [card addGestureRecognizer:tap];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(cardPanned:)];
    pan.delegate = self;
    [card addGestureRecognizer:pan];
    return card;
}

#pragma mark Layout

// Points of horizontal scrolling for one card.
- (CGFloat)stepPoints { return self.bounds.size.width * 0.55; }

// Where the deck stands, in cards: 0 is the most recent app in the middle, 1 the one before…
- (CGFloat)focus
{
    CGFloat max = MAX(_scroll.contentSize.width - _scroll.bounds.size.width, 0);
    return (max - _scroll.contentOffset.x) / self.stepPoints;
}

- (void)updateContentSizeKeepingFocus:(CGFloat)focus
{
    NSUInteger n = _cards.count;
    CGFloat w = self.bounds.size.width;
    _scroll.contentSize = CGSizeMake(w + (n > 0 ? (n - 1) : 0) * self.stepPoints, self.bounds.size.height);
    CGFloat max = MAX(_scroll.contentSize.width - w, 0);
    focus = MIN(MAX(focus, 0), n > 0 ? n - 1 : 0);
    _scroll.contentOffset = CGPointMake(max - focus * self.stepPoints, 0);
}

// The card's centre, scale and darkness for its distance d from the focus (d > 0: older, to the left).
- (void)place:(EKSwitcherCard *)card distance:(CGFloat)d
{
    CGSize cs = self.cardSize;
    CGFloat w = self.bounds.size.width, cardW = cs.width;
    CGFloat x;
    if (d >= 0) {
        // geometric steps: each card further back shows less of itself
        x = w / 2 - cardW * kFirstStep * (1 - pow(kStepShrink, d)) / (1 - kStepShrink);
    } else {
        x = w / 2 - d * cardW * 1.1;   // newer cards leave to the right faster
    }
    CGFloat scale = d > 0 ? 1 - 0.035 * MIN(d, 4) : 1;
    CGFloat nativeScale, titleAlpha = -1;
    NSUInteger index = [_cards indexOfObjectIdenticalTo:card];
    if ([_deck placeIndex:index count:_cards.count focus:(CGFloat)index - d center:&x scale:&nativeScale titleAlpha:&titleAlpha])
        scale = nativeScale / kCardScale;
    CGFloat y = self.bounds.size.height / 2 + kHeaderHeight / 3;
    card.bounds = CGRectMake(0, 0, cs.width, cs.height);
    card.center = CGPointMake(_scroll.contentOffset.x + x, y);
    card.transform = CGAffineTransformMakeScale(scale, scale);
    card.dim.alpha = d > 0 ? MIN(d, 3) * 0.08 : 0;
    card.layer.zPosition = -d;
    // the header sits above the card's left edge, and fades on cards far back
    CGFloat left = card.center.x - cs.width * scale / 2, top = y - cs.height * scale / 2;
    card.header.frame = CGRectMake(left, top - kHeaderHeight, cs.width, kHeaderHeight - 4);
    card.header.layer.zPosition = -d;
    card.header.alpha = titleAlpha >= 0 ? titleAlpha : d > 2.2 ? MAX(0, 3.2 - d) : (d < -0.5 ? MAX(0, 1 + (d + 0.5) * 2) : 1);
}

- (void)requestGeometry
{
    _deck = nil;
    NSUInteger count = _cards.count;
    __weak typeof(self) weakSelf = self;
    [EKNativeDeck requestSize:_appSize count:count ready:^(EKNativeDeck *deck) {
        EKSwitcherView *view = weakSelf;
        if (!view || view->_leaving || view->_cards.count != count) {
            EKLog(@"switcher: guest result cached, presentation changed");
            return;
        }
        // Do not move hit targets under the user's finger.
        if (view->_scroll.tracking || view->_scroll.decelerating || view->_scroll.dragging) {
            EKLog(@"switcher: local cards, scrolling, guest result cached");
            return;
        }
        for (EKSwitcherCard *card in view->_cards) {
            if (card.tag || card.layer.animationKeys.count) {
                EKLog(@"switcher: local cards, animating, guest result cached");
                return;
            }
            for (UIGestureRecognizer *g in card.gestureRecognizers)
                if (g.state == UIGestureRecognizerStateChanged || g.state == UIGestureRecognizerStateBegan) {
                    EKLog(@"switcher: local cards, gesture active, guest result cached");
                    return;
                }
        }
        view->_deck = deck;
        EKLog(@"switcher: native deck geometry, local snapshots count=%lu", (unsigned long)count);
        if (view.window) [UIView animateWithDuration:0.18 animations:^{ [view layoutCards]; }];
    }];
}

- (void)layoutCards
{
    CGFloat f = self.focus;
    for (NSUInteger i = 0; i < _cards.count; i++) {
        EKSwitcherCard *c = _cards[i];
        if (c.tag == 1) continue;   // being thrown away
        [self place:c distance:(CGFloat)i - f];
    }
}

- (void)layoutSubviews
{
    [super layoutSubviews];
    if (!_leaving) [self layoutCards];
}

- (void)scrollViewDidScroll:(UIScrollView *)scrollView { [self layoutCards]; }

// The deck settles on a card, as iOS's does.
- (void)scrollViewWillEndDragging:(UIScrollView *)scrollView withVelocity:(CGPoint)velocity targetContentOffset:(inout CGPoint *)target
{
    CGFloat max = MAX(scrollView.contentSize.width - scrollView.bounds.size.width, 0);
    CGFloat focus = (max - target->x) / self.stepPoints;
    focus = MIN(MAX(round(focus), 0), _cards.count > 0 ? _cards.count - 1 : 0);
    target->x = max - focus * self.stepPoints;
}

#pragma mark Showing and leaving

- (void)presentFromApp:(BOOL)fromApp
{
    [self layoutIfNeeded];
    [self layoutCards];
    _backdrop.alpha = 0;
    _backdropDim.alpha = 0;
    EKSwitcherCard *first = _cards.firstObject;
    for (EKSwitcherCard *c in _cards) {
        if (fromApp && c == first) {
            // the app's screen shrinks into its card
            CGFloat s = 1 / kCardScale;
            CGPoint finalCenter = c.center;
            CGAffineTransform finalTransform = c.transform;
            c.transform = CGAffineTransformMakeScale(s, s);
            c.center = CGPointMake(_scroll.contentOffset.x + _appSize.width / 2, _appSize.height / 2);
            c.clip.layer.cornerRadius = 0;
            c.header.alpha = 0;
            [UIView animateWithDuration:0.42 delay:0 usingSpringWithDamping:0.86 initialSpringVelocity:0 options:UIViewAnimationOptionAllowUserInteraction animations:^{
                c.transform = finalTransform;
                c.center = finalCenter;
                c.clip.layer.cornerRadius = self->_cornerRadius;
                c.header.alpha = 1;
            } completion:nil];
        } else {
            // the rest come in from the left (from the home screen: everything rises from below)
            CGAffineTransform end = c.transform;
            CGFloat dx = fromApp ? -self.bounds.size.width * 0.35 : 0, dy = fromApp ? 0 : self.bounds.size.height * 0.25;
            c.transform = CGAffineTransformConcat(end, CGAffineTransformMakeTranslation(dx, dy));
            c.alpha = 0;
            CGFloat headerAlpha = c.header.alpha;
            c.header.alpha = 0;
            [UIView animateWithDuration:0.42 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:0 options:UIViewAnimationOptionAllowUserInteraction animations:^{
                c.transform = end;
                c.alpha = 1;
                c.header.alpha = headerAlpha;
            } completion:nil];
        }
    }
    [UIView animateWithDuration:0.3 animations:^{
        self->_backdrop.alpha = 1;
        self->_backdropDim.alpha = 1;
    }];
}

- (void)dismissWithCompletion:(void (^)(void))completion
{
    if (_leaving) return;
    _leaving = YES;
    [UIView animateWithDuration:0.25 delay:0 options:UIViewAnimationOptionCurveEaseIn animations:^{
        self->_backdrop.alpha = 0;
        self->_backdropDim.alpha = 0;
        for (EKSwitcherCard *c in self->_cards) {
            c.transform = CGAffineTransformConcat(c.transform, CGAffineTransformMakeScale(0.9, 0.9));
            c.transform = CGAffineTransformTranslate(c.transform, 0, self.bounds.size.height * 0.15);
            c.alpha = 0;
            c.header.alpha = 0;
        }
    } completion:^(BOOL f) {
        [self removeFromSuperview];
        if (completion) completion();
    }];
}

- (void)tappedOutside:(UITapGestureRecognizer *)g
{
    for (EKSwitcherCard *c in _cards) if (CGRectContainsPoint(c.frame, [g locationInView:_scroll])) return;
    [self.delegate switcherWantsDismiss:self];
}

- (void)cardTapped:(UITapGestureRecognizer *)g
{
    EKSwitcherCard *card = (EKSwitcherCard *)g.view;
    if (_leaving) return;
    _leaving = YES;
    _scroll.userInteractionEnabled = NO;
    card.layer.zPosition = 1000;
    card.header.layer.zPosition = 1000;
    // the card grows into the app; the rest of the deck slides aside and the backdrop clears
    NSUInteger index = [_cards indexOfObject:card];
    [UIView animateWithDuration:0.38 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:0 options:0 animations:^{
        CGFloat s = 1 / kCardScale;
        card.transform = CGAffineTransformMakeScale(s, s);
        card.center = CGPointMake(self->_scroll.contentOffset.x + self->_appSize.width / 2, self->_appSize.height / 2);
        card.clip.layer.cornerRadius = 0;
        card.dim.alpha = 0;
        card.header.alpha = 0;
        for (NSUInteger i = 0; i < self->_cards.count; i++) {
            EKSwitcherCard *c = self->_cards[i];
            if (c == card) continue;
            CGFloat dx = i > index ? -self.bounds.size.width * 0.5 : self.bounds.size.width * 0.5;
            c.transform = CGAffineTransformConcat(c.transform, CGAffineTransformMakeTranslation(dx, 0));
            c.alpha = 0;
            c.header.alpha = 0;
        }
        self->_backdrop.alpha = 0;
        self->_backdropDim.alpha = 0;
    } completion:^(BOOL f) {
        [self.delegate switcher:self openApp:card.item.bundleID];
        [self removeFromSuperview];
    }];
}

#pragma mark Throwing a card away

- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer *)g
{
    if (![g isKindOfClass:UIPanGestureRecognizer.class]) return YES;
    CGPoint v = [(UIPanGestureRecognizer *)g velocityInView:self];
    return fabs(v.y) > fabs(v.x);   // sideways is the deck's scrolling
}

- (void)cardPanned:(UIPanGestureRecognizer *)g
{
    EKSwitcherCard *card = (EKSwitcherCard *)g.view;
    NSUInteger index = [_cards indexOfObject:card];
    if (index == NSNotFound || _leaving) return;
    CGFloat dy = [g translationInView:self].y;
    CGFloat d = (CGFloat)index - self.focus;
    if (g.state == UIGestureRecognizerStateBegan || g.state == UIGestureRecognizerStateChanged) {
        [self place:card distance:d];
        CGFloat shown = dy < 0 ? dy : dy * 0.25;   // down gives way only a little
        card.center = CGPointMake(card.center.x, card.center.y + shown);
        card.header.frame = CGRectOffset(card.header.frame, 0, shown);
        return;
    }
    CGFloat vy = [g velocityInView:self].y;
    BOOL away = g.state == UIGestureRecognizerStateEnded && (dy < -self.cardSize.height * 0.3 || vy < -900);
    if (!away) {
        [UIView animateWithDuration:0.35 delay:0 usingSpringWithDamping:0.8 initialSpringVelocity:0 options:UIViewAnimationOptionAllowUserInteraction animations:^{
            [self place:card distance:d];
        } completion:nil];
        return;
    }
    card.tag = 1;
    NSString *bundleID = card.item.bundleID;
    CGFloat travel = card.center.y + self.cardSize.height;
    NSTimeInterval duration = MIN(0.35, MAX(0.15, travel / MAX(fabs(vy), 1200)));
    [UIView animateWithDuration:duration delay:0 options:UIViewAnimationOptionCurveEaseOut animations:^{
        card.center = CGPointMake(card.center.x, -self.cardSize.height);
        card.header.frame = CGRectOffset(card.header.frame, 0, -travel);
        card.header.alpha = 0;
    } completion:^(BOOL f) {
        [card.header removeFromSuperview];
        [card removeFromSuperview];
    }];
    [self.delegate switcher:self closeApp:bundleID];
    [self dropCard:card];
}

- (void)dropCard:(EKSwitcherCard *)card
{
    CGFloat focus = self.focus;
    NSUInteger index = [_cards indexOfObject:card];
    if (index == NSNotFound) return;
    [_cards removeObjectAtIndex:index];
    if (_cards.count == 0) {
        [self.delegate switcherWantsDismiss:self];
        return;
    }
    [self requestGeometry];
    // the deck closes the gap
    if (index < focus || focus > _cards.count - 1) focus = MAX(focus - 1, 0);
    [UIView animateWithDuration:0.4 delay:0 usingSpringWithDamping:0.88 initialSpringVelocity:0 options:UIViewAnimationOptionAllowUserInteraction animations:^{
        [self updateContentSizeKeepingFocus:round(focus)];
        [self layoutCards];
    } completion:nil];
}

- (void)removeItem:(NSString *)bundleID
{
    for (EKSwitcherCard *c in [_cards copy]) {
        if (![c.item.bundleID isEqualToString:bundleID] || c.tag == 1) continue;
        c.tag = 1;
        [UIView animateWithDuration:0.2 animations:^{ c.alpha = 0; c.header.alpha = 0; } completion:^(BOOL f) {
            [c.header removeFromSuperview];
            [c removeFromSuperview];
        }];
        [self dropCard:c];
    }
}

@end
