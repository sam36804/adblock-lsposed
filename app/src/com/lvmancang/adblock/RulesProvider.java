package com.lvmancang.adblock;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;

/** 给被 Hook 的应用进程查询屏蔽规则：content://.../rules?pkg=包名 */
public class RulesProvider extends ContentProvider {
    @Override
    public boolean onCreate() { return true; }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        MatrixCursor cursor = new MatrixCursor(new String[]{"host", "blocked"});
        String pkg = uri.getQueryParameter("pkg");
        if (pkg != null && getContext() != null
                && "rewrite".equals(uri.getQueryParameter("type"))) {
            cursor.addRow(new Object[]{"__rewrite__",
                    Store.rewriteRules(getContext(), pkg)});
            return cursor;
        }
        if (pkg != null && getContext() != null) {
            for (String[] r : Store.rulesFor(getContext(), pkg)) {
                cursor.addRow(new Object[]{r[0], r[1]});
            }
        }
        return cursor;
    }

    @Override public String getType(Uri uri) { return "vnd.android.cursor.dir/rules"; }
    @Override
    public Uri insert(Uri uri, ContentValues values) {
        if (getContext() != null && values != null) {
            return Store.appendValues(getContext(), values) ? uri : null;
        }
        return null;
    }
    @Override public int delete(Uri uri, String s, String[] a) { return 0; }
    @Override public int update(Uri uri, ContentValues v, String s, String[] a) { return 0; }
}
