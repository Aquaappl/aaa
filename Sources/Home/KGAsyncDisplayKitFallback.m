#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>

// YouTube ships AsyncDisplayKit's CALayer transaction-container category only as a
// protocol/declaration (the implementation is dead-stripped from the app image), so
// calling these methods crashes. Recreate the small Texture category here using
// YouTube's own private _ASAsyncTransaction/_ASAsyncTransactionGroup classes. Returning
// inert values is not enough: AsyncDisplayKit uses the transaction to commit layer
// contents, which is why text and images were invisible while video still played.
static char KGContainerKey;
static char KGCurrentTransactionKey;
static char KGTransactionsKey;

@interface CALayer (KAGURAAsyncDisplayKitTransactions)
- (BOOL)asyncdisplaykit_isAsyncTransactionContainer;
- (void)asyncdisplaykit_setAsyncTransactionContainer:(BOOL)value;
- (NSInteger)asyncdisplaykit_asyncTransactionContainerState;
- (id)asyncdisplaykit_currentAsyncTransaction;
- (void)asyncdisplaykit_setCurrentAsyncTransaction:(id)transaction;
- (id)asyncdisplaykit_asyncTransaction;
- (id)asyncdisplaykit_asyncLayerTransactions;
- (void)asyncdisplaykit_setAsyncLayerTransactions:(id)transactions;
- (id)asyncdisplaykit_parentTransactionContainer;
- (void)asyncdisplaykit_cancelAsyncTransactions;
- (void)asyncdisplaykit_asyncTransactionContainerWillBeginTransaction:(id)transaction;
- (void)asyncdisplaykit_asyncTransactionContainerDidCompleteTransaction:(id)transaction;
- (void)asyncdisplaykit_asyncTransactionContainerStateDidChange;
@end

@interface UIView (KAGURAAsyncDisplayKitTransactions)
- (BOOL)asyncdisplaykit_isAsyncTransactionContainer;
- (void)asyncdisplaykit_setAsyncTransactionContainer:(BOOL)value;
- (NSInteger)asyncdisplaykit_asyncTransactionContainerState;
- (id)asyncdisplaykit_currentAsyncTransaction;
- (void)asyncdisplaykit_setCurrentAsyncTransaction:(id)transaction;
- (void)asyncdisplaykit_cancelAsyncTransactions;
@end

@implementation CALayer (KAGURAAsyncDisplayKitTransactions)
- (BOOL)asyncdisplaykit_isAsyncTransactionContainer {
    return [objc_getAssociatedObject(self, &KGContainerKey) boolValue];
}
- (void)asyncdisplaykit_setAsyncTransactionContainer:(BOOL)value {
    objc_setAssociatedObject(self, &KGContainerKey, @(value), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}
- (NSInteger)asyncdisplaykit_asyncTransactionContainerState {
    NSSet *transactions = objc_getAssociatedObject(self, &KGTransactionsKey);
    return transactions.count == 0 ? 0 : 1;
}
- (id)asyncdisplaykit_currentAsyncTransaction {
    return objc_getAssociatedObject(self, &KGCurrentTransactionKey);
}
- (void)asyncdisplaykit_setCurrentAsyncTransaction:(id)transaction {
    objc_setAssociatedObject(self, &KGCurrentTransactionKey, transaction, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}
- (id)asyncdisplaykit_asyncLayerTransactions {
    return objc_getAssociatedObject(self, &KGTransactionsKey);
}
- (void)asyncdisplaykit_setAsyncLayerTransactions:(id)transactions {
    objc_setAssociatedObject(self, &KGTransactionsKey, transactions, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}
- (id)asyncdisplaykit_asyncTransaction {
    id transaction = [self asyncdisplaykit_currentAsyncTransaction];
    if (transaction) return transaction;
    Class transactionClass = NSClassFromString(@"_ASAsyncTransaction");
    Class groupClass = NSClassFromString(@"_ASAsyncTransactionGroup");
    if (!transactionClass) return nil;
    NSMutableSet *transactions = [self asyncdisplaykit_asyncLayerTransactions];
    if (!transactions) {
        transactions = [NSMutableSet set];
        [self asyncdisplaykit_setAsyncLayerTransactions:transactions];
    }
    __weak CALayer *weakSelf = self;
    id completion = ^(id completed, BOOL cancelled) {
        CALayer *strongSelf = weakSelf;
        if (!strongSelf) return;
        NSMutableSet *current = [strongSelf asyncdisplaykit_asyncLayerTransactions];
        [current removeObject:completed];
        if (current.count == 0) [strongSelf asyncdisplaykit_setAsyncLayerTransactions:nil];
        [strongSelf asyncdisplaykit_asyncTransactionContainerDidCompleteTransaction:completed];
    };
    SEL initSel = NSSelectorFromString(@"initWithCompletionBlock:");
    if (![transactionClass instancesRespondToSelector:initSel]) return nil;
    transaction = ((id (*)(id, SEL, id))objc_msgSend)([transactionClass alloc], initSel, completion);
    if (!transaction) return nil;
    [transactions addObject:transaction];
    [self asyncdisplaykit_setCurrentAsyncTransaction:transaction];
    [self asyncdisplaykit_asyncTransactionContainerWillBeginTransaction:transaction];
    if (groupClass) {
        id group = ((id (*)(id, SEL))objc_msgSend)(groupClass, NSSelectorFromString(@"mainTransactionGroup"));
        SEL addSel = NSSelectorFromString(@"addTransactionContainer:");
        if (group && [group respondsToSelector:addSel])
            ((void (*)(id, SEL, id))objc_msgSend)(group, addSel, self);
    }
    return transaction;
}
- (id)asyncdisplaykit_parentTransactionContainer {
    CALayer *layer = self;
    while (layer && ![layer asyncdisplaykit_isAsyncTransactionContainer]) layer = layer.superlayer;
    return layer;
}
- (void)asyncdisplaykit_cancelAsyncTransactions {
    id transaction = [self asyncdisplaykit_currentAsyncTransaction];
    SEL commitSel = NSSelectorFromString(@"commit");
    if ([transaction respondsToSelector:commitSel]) ((void (*)(id, SEL))objc_msgSend)(transaction, commitSel);
    [self asyncdisplaykit_setCurrentAsyncTransaction:nil];
    for (id item in [[self asyncdisplaykit_asyncLayerTransactions] copy]) {
        SEL cancelSel = NSSelectorFromString(@"cancel");
        if ([item respondsToSelector:cancelSel]) ((void (*)(id, SEL))objc_msgSend)(item, cancelSel);
    }
}
- (void)asyncdisplaykit_asyncTransactionContainerWillBeginTransaction:(id)transaction {}
- (void)asyncdisplaykit_asyncTransactionContainerDidCompleteTransaction:(id)transaction {}
- (void)asyncdisplaykit_asyncTransactionContainerStateDidChange {}
@end

@implementation UIView (KAGURAAsyncDisplayKitTransactions)
- (BOOL)asyncdisplaykit_isAsyncTransactionContainer { return [self.layer asyncdisplaykit_isAsyncTransactionContainer]; }
- (void)asyncdisplaykit_setAsyncTransactionContainer:(BOOL)value { [self.layer asyncdisplaykit_setAsyncTransactionContainer:value]; }
- (NSInteger)asyncdisplaykit_asyncTransactionContainerState { return [self.layer asyncdisplaykit_asyncTransactionContainerState]; }
- (id)asyncdisplaykit_currentAsyncTransaction { return [self.layer asyncdisplaykit_currentAsyncTransaction]; }
- (void)asyncdisplaykit_setCurrentAsyncTransaction:(id)transaction { [self.layer asyncdisplaykit_setCurrentAsyncTransaction:transaction]; }
- (void)asyncdisplaykit_cancelAsyncTransactions { [self.layer asyncdisplaykit_cancelAsyncTransactions]; }
@end
