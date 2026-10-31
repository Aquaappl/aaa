#import "KGLocalRepo.h"

// The bundled local apt repository was removed: packages come from the repos
// the user adds in Sileo, never from KAGURA. The stage entry point stays as a
// no-op because the Xcode project still references this file; delete the file
// together with the stale project reference on the next project regeneration.

void KGLocalRepoStage(void) {
}
