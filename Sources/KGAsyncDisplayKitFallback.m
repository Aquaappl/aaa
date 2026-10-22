#import <UIKit/UIKit.h>

// YouTube ships AsyncDisplayKit compiled into its main image. The categories that
// decorate UIKit's private _ASDisplayLayer are not registered when that image is
// dlopen()ed in-process, so the app crashes on:
//   -[_ASDisplayLayer asyncdisplaykit_isAsyncTransactionContainer]
// Provide inert implementations on CALayer so the inherited private layer class
// responds. This only avoids the missing-category crash; transactions are disabled.
@interface CALayer (KAGURAAsyncDisplayKitFallback)
- (BOOL)asyncdisplaykit_isAsyncTransactionContainer;
- (void)asyncdisplaykit_setAsyncTransactionContainer:(BOOL)value;
- (id)asyncdisplaykit_asyncTransactionContainer;
- (NSInteger)asyncdisplaykit_asyncTransactionContainerState;
- (void)asyncdisplaykit_asyncTransactionContainerWillBeginTransaction:(id)transaction;
- (void)asyncdisplaykit_asyncTransactionContainerDidCompleteTransaction:(id)transaction;
- (void)asyncdisplaykit_asyncTransactionContainerStateDidChange;
- (id)asyncdisplaykit_currentAsyncTransaction;
- (void)asyncdisplaykit_setCurrentAsyncTransaction:(id)transaction;
- (id)asyncdisplaykit_asyncTransaction;
- (id)asyncdisplaykit_asyncLayerTransactions;
- (void)asyncdisplaykit_setAsyncLayerTransactions:(id)transactions;
- (id)asyncdisplaykit_parentTransactionContainer;
- (id)asyncdisplaykit_context;
- (id)asyncdisplaykit_node;
- (void)asyncdisplaykit_cancelAsyncTransactions;
@end

@implementation CALayer (KAGURAAsyncDisplayKitFallback)
- (BOOL)asyncdisplaykit_isAsyncTransactionContainer { return NO; }
- (void)asyncdisplaykit_setAsyncTransactionContainer:(BOOL)value { (void)value; }
- (id)asyncdisplaykit_asyncTransactionContainer { return nil; }
- (NSInteger)asyncdisplaykit_asyncTransactionContainerState { return 0; }
- (void)asyncdisplaykit_asyncTransactionContainerWillBeginTransaction:(id)transaction { (void)transaction; }
- (void)asyncdisplaykit_asyncTransactionContainerDidCompleteTransaction:(id)transaction { (void)transaction; }
- (void)asyncdisplaykit_asyncTransactionContainerStateDidChange {}
- (id)asyncdisplaykit_currentAsyncTransaction { return nil; }
- (void)asyncdisplaykit_setCurrentAsyncTransaction:(id)transaction { (void)transaction; }
- (id)asyncdisplaykit_asyncTransaction { return nil; }
- (id)asyncdisplaykit_asyncLayerTransactions { return nil; }
- (void)asyncdisplaykit_setAsyncLayerTransactions:(id)transactions { (void)transactions; }
- (id)asyncdisplaykit_parentTransactionContainer { return nil; }
- (id)asyncdisplaykit_context { return nil; }
- (id)asyncdisplaykit_node { return nil; }
- (void)asyncdisplaykit_cancelAsyncTransactions {}
@end
