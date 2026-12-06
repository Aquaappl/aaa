// Escapist — the app switcher, laid out and moving like iOS's card deck on iPhone (iOS's own
// switcher is part of SpringBoard.framework and runs only in the real SpringBoard; the user asked
// for one that looks and moves like it, 2026-12-06).
#pragma once
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface EKSwitcherItem : NSObject
@property (copy) NSString *bundleID;
@property (copy) NSString *title;
@property (nullable) UIImage *icon;
@property (nullable) UIView *snapshot;   // the app's screen, at the app's full size
@end

@class EKSwitcherView;

@protocol EKSwitcherViewDelegate <NSObject>
/// The card was tapped and has grown to the app's frame: the app should be shown now.
- (void)switcher:(EKSwitcherView *)switcher openApp:(NSString *)bundleID;
/// The card was swiped away.
- (void)switcher:(EKSwitcherView *)switcher closeApp:(NSString *)bundleID;
/// A tap outside the cards, or the last card was swiped away.
- (void)switcherWantsDismiss:(EKSwitcherView *)switcher;
@end

@interface EKSwitcherView : UIView
- (instancetype)initWithFrame:(CGRect)frame appSize:(CGSize)appSize items:(NSArray<EKSwitcherItem *> *)items;
@property (weak) id<EKSwitcherViewDelegate> delegate;
/// Shows the deck. With fromApp the first card grows out of the app's full frame (the switcher was
/// opened over that app); without, the cards rise from below (opened over the home screen).
- (void)presentFromApp:(BOOL)fromApp;
/// Fades the deck away (going home).
- (void)dismissWithCompletion:(void (^_Nullable)(void))completion;
/// The app went away while the switcher is shown.
- (void)removeItem:(NSString *)bundleID;
@end

NS_ASSUME_NONNULL_END
